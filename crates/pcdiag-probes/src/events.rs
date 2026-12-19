//! `EventLogProbe` for Windows: `EvtQuery` with an XPath filter, events
//! rendered as XML and reduced to provider, ID, time and `EventData`.
//!
//! Filtering happens in the event log service, so even a large log only
//! sends the matching events. `EvtNext` gets the remaining time of the
//! call as its own timeout (layer 1); the whole read also runs under
//! [`blocking`] (layer 3 backup).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use pcdiag_core::probe::events::{format_system_time, parse_system_time};
use pcdiag_core::probe::{Event, EventFilter, EventLogProbe};
use pcdiag_core::{ProbeError, ProbeResult};

use crate::blocking::blocking;

const TIMEOUT: Duration = Duration::from_secs(8);

/// The event log service rejects a query with more than about 22 terms
/// ("the specified query is invalid", 0x80073A99; measured on Windows 11:
/// 21 providers and the time pass, 22 do not). Longer lists of providers
/// or IDs are split into several queries of at most this many each, so a
/// query has at most 8 + 8 + 4 levels + the time.
const MAX_TERMS: usize = 8;

#[derive(Debug, Default)]
pub struct WindowsEventLog;

#[async_trait]
impl EventLogProbe for WindowsEventLog {
    async fn read(&self, log: &str, filter: &EventFilter) -> ProbeResult<Vec<Event>> {
        let log = log.to_owned();
        let queries = xpaths(filter);
        let max = filter.max_events;
        blocking(TIMEOUT + Duration::from_secs(1), move || {
            #[cfg(windows)]
            {
                let deadline = Instant::now() + TIMEOUT;
                let mut events = Vec::new();
                for xpath in &queries {
                    events.extend(windows_read(&log, xpath, max, deadline)?);
                }
                // The chunks do not overlap; merge them newest first.
                events.sort_by_key(|e| std::cmp::Reverse(e.time));
                events.truncate(max);
                Ok(events)
            }
            #[cfg(not(windows))]
            {
                let _ = (log, queries, max, Instant::now());
                Err(ProbeError::Unavailable("event log needs Windows".into()))
            }
        })
        .await
    }
}

/// The queries for `filter`: one, or one per chunk of providers and IDs
/// when the lists are long (see [`MAX_TERMS`]).
fn xpaths(filter: &EventFilter) -> Vec<String> {
    // An empty list is one empty chunk: no condition on that field.
    let chunks = |len: usize| -> Vec<std::ops::Range<usize>> {
        (0..len.max(1))
            .step_by(MAX_TERMS)
            .map(|start| start..(start + MAX_TERMS).min(len))
            .collect()
    };
    let mut queries = Vec::new();
    for providers in chunks(filter.providers.len()) {
        for ids in chunks(filter.ids.len()) {
            queries.push(xpath(&EventFilter {
                providers: filter.providers[providers.clone()].to_vec(),
                ids: filter.ids[ids].to_vec(),
                ..filter.clone()
            }));
        }
    }
    queries
}

/// `*[System[Provider[@Name='A' or @Name='B'] and (EventID=41 or
/// EventID=1001) and TimeCreated[@SystemTime>='...']]]`.
fn xpath(filter: &EventFilter) -> String {
    let mut parts = Vec::new();
    let providers: Vec<String> = filter
        .providers
        .iter()
        // An apostrophe cannot be escaped in an XPath literal; no provider
        // we ask for has one.
        .filter(|p| !p.contains('\''))
        .map(|p| format!("@Name='{p}'"))
        .collect();
    if !providers.is_empty() {
        parts.push(format!("Provider[{}]", providers.join(" or ")));
    }
    if !filter.ids.is_empty() {
        let ids: Vec<String> = filter
            .ids
            .iter()
            .map(|id| format!("EventID={id}"))
            .collect();
        parts.push(format!("({})", ids.join(" or ")));
    }
    if let Some(max) = filter.max_level {
        let levels: Vec<String> = (1..=max).map(|l| format!("Level={l}")).collect();
        parts.push(format!("({})", levels.join(" or ")));
    }
    parts.push(format!(
        "TimeCreated[@SystemTime>='{}']",
        format_system_time(filter.since)
    ));
    format!("*[System[{}]]", parts.join(" and "))
}

/// The parts of a rendered event a check needs. `None` for XML without
/// a provider, ID or time.
fn parse_event_xml(xml: &str) -> Option<Event> {
    let provider = attribute(xml, "<Provider ", "Name")?;
    let id = {
        let start = xml.find("<EventID")?;
        let open_end = start + xml[start..].find('>')? + 1;
        let close = open_end + xml[open_end..].find("</EventID>")?;
        xml[open_end..close].trim().parse().ok()?
    };
    let time = parse_system_time(&attribute(xml, "<TimeCreated ", "SystemTime")?)?;
    let level = element(xml, "Level")
        .and_then(|l| l.trim().parse().ok())
        .unwrap_or(0);
    let user = attribute(xml, "<Security ", "UserID");
    let mut data = BTreeMap::new();
    if let Some(start) = xml.find("<EventData") {
        let end = xml[start..]
            .find("</EventData>")
            .map_or(xml.len(), |e| start + e);
        let mut rest = &xml[start..end];
        let mut position = 0;
        while let Some(at) = rest.find("<Data") {
            rest = &rest[at + 5..];
            // `<Data>` or `<Data Name='x'>`, not `<DataItem>`.
            if !rest.starts_with(['>', ' ', '/']) {
                continue;
            }
            position += 1;
            let tag_end = rest.find('>')?;
            let tag = &rest[..tag_end];
            let name = attribute(&format!("<Data {tag}>"), "<Data ", "Name")
                .unwrap_or_else(|| position.to_string());
            if tag.ends_with('/') {
                data.insert(name, String::new());
                rest = &rest[tag_end + 1..];
                continue;
            }
            let body = &rest[tag_end + 1..];
            let close = body.find("</Data>").unwrap_or(body.len());
            data.insert(name, unescape(&body[..close]));
            rest = &body[close..];
        }
    }
    Some(Event {
        provider: unescape(&provider),
        id,
        time,
        level,
        user,
        data,
    })
}

/// Text of the first `<name>...</name>` element.
fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&format!("</{name}>"))?;
    Some(&xml[start..end])
}

/// Value of `name='...'` (or `"..."`) in the first tag starting with `tag`.
fn attribute(xml: &str, tag: &str, name: &str) -> Option<String> {
    let start = xml.find(tag)?;
    let tag_text = &xml[start..start + xml[start..].find('>')?];
    let pattern = format!(" {name}=");
    let at = tag_text.find(&pattern)? + pattern.len();
    let quote = tag_text[at..].chars().next()?;
    let value = &tag_text[at + 1..];
    Some(value[..value.find(quote)?].to_owned())
}

/// XML entities: the five named ones and numeric references.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        let Some(semi) = rest.find(';') else { break };
        let entity = &rest[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(windows)]
fn windows_read(log: &str, xpath: &str, max: usize, deadline: Instant) -> ProbeResult<Vec<Event>> {
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT,
    };
    use windows::Win32::System::EventLog::{
        EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
        EvtRender, EvtRenderEventXml,
    };
    use windows::core::{HRESULT, HSTRING};

    /// Closes an event log handle on every path.
    struct Handle(EVT_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from EvtQuery/EvtNext and is closed once.
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }

    const ERROR_EVT_CHANNEL_NOT_FOUND: u32 = 15007;
    let map = |e: windows::core::Error, what: &str| -> ProbeError {
        let code = e.code();
        if code == HRESULT::from_win32(ERROR_ACCESS_DENIED.0) {
            ProbeError::AccessDenied
        } else if code == HRESULT::from_win32(ERROR_TIMEOUT.0) {
            ProbeError::Timeout
        } else if code == HRESULT::from_win32(ERROR_EVT_CHANNEL_NOT_FOUND) {
            ProbeError::Unavailable(format!("event log {log} not found"))
        } else {
            ProbeError::Other(format!("{what}: {e}"))
        }
    };

    // SAFETY: valid wide strings; the returned handle is owned by `query`.
    let query = Handle(
        unsafe {
            EvtQuery(
                None,
                &HSTRING::from(log),
                &HSTRING::from(xpath),
                EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
            )
        }
        .map_err(|e| map(e, "EvtQuery"))?,
    );
    let mut events = Vec::new();
    let mut buffer: Vec<u16> = vec![0; 8192];
    while events.len() < max {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ProbeError::Timeout);
        }
        let mut batch = [0isize; 32];
        let mut returned = 0u32;
        let want = batch.len().min(max - events.len());
        // SAFETY: `batch` has room for `want` handles; each returned handle
        // is wrapped in `Handle` right away.
        match unsafe {
            EvtNext(
                query.0,
                &mut batch[..want],
                u32::try_from(left.as_millis()).unwrap_or(u32::MAX),
                0,
                &raw mut returned,
            )
        } {
            Ok(()) => {}
            Err(e) if e.code() == HRESULT::from_win32(ERROR_NO_MORE_ITEMS.0) => break,
            Err(e) => return Err(map(e, "EvtNext")),
        }
        let handles: Vec<Handle> = batch[..returned as usize]
            .iter()
            .map(|h| Handle(EVT_HANDLE(*h)))
            .collect();
        for event in &handles {
            let mut used = 0u32;
            let mut count = 0u32;
            loop {
                let size = u32::try_from(buffer.len() * 2).unwrap_or(u32::MAX);
                // SAFETY: `buffer` holds `size` bytes; EvtRender writes at most that.
                let rendered = unsafe {
                    EvtRender(
                        None,
                        event.0,
                        EvtRenderEventXml.0,
                        size,
                        Some(buffer.as_mut_ptr().cast()),
                        &raw mut used,
                        &raw mut count,
                    )
                };
                match rendered {
                    Ok(()) => break,
                    Err(e) if e.code() == HRESULT::from_win32(ERROR_INSUFFICIENT_BUFFER.0) => {
                        buffer.resize((used as usize).div_ceil(2), 0);
                    }
                    Err(e) => return Err(map(e, "EvtRender")),
                }
            }
            let chars = (used as usize / 2).min(buffer.len());
            let xml = String::from_utf16_lossy(&buffer[..chars]);
            if let Some(event) = parse_event_xml(xml.trim_end_matches('\0')) {
                events.push(event);
            }
        }
        if returned == 0 {
            break;
        }
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xpath_filter() {
        let filter = EventFilter {
            ids: vec![41, 1001],
            providers: vec!["Microsoft-Windows-Kernel-Power".into(), "Bad'Name".into()],
            since: 0,
            max_events: 10,
            max_level: None,
        };
        assert_eq!(
            xpath(&filter),
            "*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=41 or EventID=1001) \
             and TimeCreated[@SystemTime>='1970-01-01T00:00:00.000Z']]]"
        );
        let errors = EventFilter {
            ids: vec![],
            providers: vec![],
            max_level: Some(2),
            ..filter
        };
        assert_eq!(
            xpath(&errors),
            "*[System[(Level=1 or Level=2) and TimeCreated[@SystemTime>='1970-01-01T00:00:00.000Z']]]"
        );
        assert_eq!(xpaths(&errors), [xpath(&errors)]);
        // 20 providers and 9 IDs: chunks of 8, 8 and 4 providers times
        // 8 and 1 IDs.
        let long = EventFilter {
            providers: (0..20).map(|i| format!("P{i}")).collect(),
            ids: (1..=9).collect(),
            ..errors
        };
        let queries = xpaths(&long);
        assert_eq!(queries.len(), 6);
        assert!(queries[5].contains("@Name='P16'") && queries[5].contains("EventID=9"));
        assert!(
            queries
                .iter()
                .all(|q| q.matches(" or ").count() <= 7 + 7 + 1)
        );
    }

    /// Shapes seen on the developer PC (values replaced).
    #[test]
    fn rendered_events() {
        let xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
            <Provider Name='Application Error' Guid='{a}'/><EventID Qualifiers='0'>1000</EventID>\
            <Version>0</Version><Level>2</Level><TimeCreated SystemTime='2026-12-17T20:33:32.8029342Z'/>\
            <Security UserID='S-1-5-18'/></System><EventData>\
            <Data Name='AppName'>Example &amp; Co.exe</Data><Data Name='ExceptionCode'>c0000409</Data>\
            <Data Name='Empty'/><Data Name='AppPath'></Data></EventData></Event>";
        let e = parse_event_xml(xml).unwrap();
        assert_eq!((e.provider.as_str(), e.id), ("Application Error", 1000));
        assert_eq!(e.time, parse_system_time("2026-12-17T20:33:32Z").unwrap());
        assert_eq!(e.data["AppName"], "Example & Co.exe");
        assert_eq!(e.data["ExceptionCode"], "c0000409");
        assert_eq!(e.data["Empty"], "");
        assert_eq!(e.data["AppPath"], "");
        assert_eq!(e.level, 2);
        assert_eq!(e.user.as_deref(), Some("S-1-5-18"));

        // Unnamed data (EventLog 6008, BugCheck 1001) by position.
        let xml = "<Event><System><Provider Name='EventLog'/><EventID Qualifiers='32768'>6008</EventID>\
            <TimeCreated SystemTime='2026-10-18T14:48:40.7866332Z'/></System><EventData><Data>14:48:32</Data>\
            <Data>2026-10-18</Data><Data></Data><Binary>EA07</Binary></EventData></Event>";
        let e = parse_event_xml(xml).unwrap();
        assert_eq!(e.id, 6008);
        assert_eq!(e.data["1"], "14:48:32");
        assert_eq!(e.data["2"], "2026-10-18");
        assert_eq!(e.data["3"], "");
        assert_eq!(e.level, 0, "no <Level> element");
        assert_eq!(e.user, None, "no <Security> element");
        assert!(parse_event_xml("<Event><System></System></Event>").is_none());
    }

    #[test]
    fn entities() {
        assert_eq!(
            unescape("a &lt;b&gt; &#x41;&#66; &bogus; &"),
            "a <b> AB &bogus; &"
        );
    }
}
