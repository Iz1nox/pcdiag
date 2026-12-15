//! `WmiProbe` for Windows: WQL queries through COM (`IWbemServices`) on a
//! dedicated thread pool.
//!
//! Timeouts (PLAN.md section 3.2):
//! - layer 1: queries are semi-synchronous (`WBEM_FLAG_RETURN_IMMEDIATELY |
//!   WBEM_FLAG_FORWARD_ONLY`) and results are pulled with
//!   `IEnumWbemClassObject::Next` using a timeout, so a slow provider ends
//!   with `ProbeError::Timeout` and the thread stays usable;
//! - layer 2: calls that cannot be bounded this way (e.g. `ConnectServer`
//!   on a broken WMI service) are caught by the pool, which replaces the
//!   stuck thread and finally reports WMI as not responding.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use pcdiag_core::probe::{WmiProbe, WmiRow, WmiValue};
use pcdiag_core::{ProbeError, ProbeResult};
use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, VARIANT_FALSE};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_IMP_LEVEL_IMPERSONATE, SAFEARRAY,
};
use windows::Win32::System::Ole::{SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound};
use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows::Win32::System::Variant::{
    VARENUM, VARIANT, VT_ARRAY, VT_BOOL, VT_BSTR, VT_EMPTY, VT_I1, VT_I2, VT_I4, VT_I8, VT_NULL,
    VT_R4, VT_R8, VT_TYPEMASK, VT_UI1, VT_UI2, VT_UI4, VT_UI8, VariantClear,
};
use windows::Win32::System::Wmi::{
    IEnumWbemClassObject, IWbemClassObject, IWbemLocator, IWbemServices, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_NONSYSTEM_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_TIMEDOUT, WbemLocator,
};
use windows::core::{BSTR, HRESULT, PCWSTR};

use crate::pool::{Executor, Pool};

/// Default limit for one query; below the 10 s check timeout so the check
/// still gets a meaningful result.
pub const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(8);

const WORKERS: usize = 4;
const MAX_SPARES: usize = 4;
const GRACE: Duration = Duration::from_secs(1);

/// WMI probe backed by a COM thread pool.
pub struct WindowsWmi {
    pool: Pool<WmiExecutor>,
    timeout: Duration,
}

impl WindowsWmi {
    #[must_use]
    pub fn new(timeout: Duration) -> Self {
        Self {
            pool: Pool::new("pcdiag-wmi", WmiExecutor, WORKERS, MAX_SPARES, GRACE),
            timeout,
        }
    }
}

impl Default for WindowsWmi {
    fn default() -> Self {
        Self::new(DEFAULT_QUERY_TIMEOUT)
    }
}

#[async_trait]
impl WmiProbe for WindowsWmi {
    async fn query(&self, namespace: &str, wql: &str) -> ProbeResult<Vec<WmiRow>> {
        self.pool
            .call((namespace.to_owned(), wql.to_owned()), self.timeout)
            .await
    }
}

struct WmiExecutor;

/// COM state of one worker thread.
struct ComState {
    locator: IWbemLocator,
    /// Connections per namespace (lower-case), reused between queries.
    services: HashMap<String, IWbemServices>,
    _com: ComGuard,
}

/// Balances a successful `CoInitializeEx` on drop.
struct ComGuard;

impl Drop for ComGuard {
    fn drop(&mut self) {
        // SAFETY: created only after CoInitializeEx succeeded on this thread.
        unsafe { CoUninitialize() };
    }
}

impl Executor for WmiExecutor {
    type State = ComState;
    type Request = (String, String);
    type Response = Vec<WmiRow>;

    fn init(&self) -> ProbeResult<ComState> {
        // SAFETY: plain COM initialisation of this worker thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == RPC_E_CHANGED_MODE || hr.is_err() {
            return Err(map_hresult(hr, "CoInitializeEx"));
        }
        let com = ComGuard;
        // SAFETY: COM is initialised on this thread.
        let locator: IWbemLocator =
            unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }
                .map_err(|e| map_hresult(e.code(), "WbemLocator"))?;
        Ok(ComState {
            locator,
            services: HashMap::new(),
            _com: com,
        })
    }

    fn run(
        &self,
        state: &mut ComState,
        (namespace, wql): (String, String),
        timeout: Duration,
    ) -> ProbeResult<Vec<WmiRow>> {
        let deadline = Instant::now() + timeout;
        let services = connect(state, &namespace)?;
        let result = query(&services, &wql, deadline);
        if matches!(result, Err(ProbeError::Unavailable(_))) {
            // The connection may be dead (WMI service restarted): reconnect
            // next time.
            state.services.remove(&namespace.to_lowercase());
        }
        result
    }
}

fn connect(state: &mut ComState, namespace: &str) -> ProbeResult<IWbemServices> {
    let key = namespace.to_lowercase();
    if let Some(services) = state.services.get(&key) {
        return Ok(services.clone());
    }
    let empty = BSTR::new();
    // SAFETY: COM is initialised on this thread; all BSTRs live long enough.
    let services = unsafe {
        state.locator.ConnectServer(
            &BSTR::from(namespace),
            &empty,
            &empty,
            &empty,
            0,
            &empty,
            None,
        )
    }
    .map_err(|e| map_hresult(e.code(), namespace))?;
    // SAFETY: `services` is a valid proxy; standard settings for local WMI.
    unsafe {
        CoSetProxyBlanket(
            &services,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
    }
    .map_err(|e| map_hresult(e.code(), "CoSetProxyBlanket"))?;
    state.services.insert(key, services.clone());
    Ok(services)
}

fn query(services: &IWbemServices, wql: &str, deadline: Instant) -> ProbeResult<Vec<WmiRow>> {
    // SAFETY: valid proxy, valid BSTRs.
    let enumerator: IEnumWbemClassObject = unsafe {
        services.ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from(wql),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )
    }
    .map_err(|e| map_hresult(e.code(), wql))?;

    let mut rows = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ProbeError::Timeout);
        }
        let wait_ms = i32::try_from(left.as_millis()).unwrap_or(i32::MAX).max(1);
        let mut objects = [None];
        let mut returned = 0u32;
        // SAFETY: one output slot and a valid out pointer.
        let hr = unsafe { enumerator.Next(wait_ms, &mut objects, &mut returned) };
        if hr == HRESULT(WBEM_S_TIMEDOUT.0) {
            continue; // the loop re-checks the deadline
        }
        if hr.is_err() {
            return Err(map_hresult(hr, wql));
        }
        match objects[0].take() {
            Some(object) if returned == 1 => rows.push(read_object(&object)?),
            // WBEM_S_FALSE with nothing returned: end of the result set.
            _ => return Ok(rows),
        }
    }
}

fn read_object(object: &IWbemClassObject) -> ProbeResult<WmiRow> {
    let mut row = WmiRow::new();
    // SAFETY: valid object; enumeration is ended below.
    unsafe { object.BeginEnumeration(WBEM_FLAG_NONSYSTEM_ONLY.0) }
        .map_err(|e| map_hresult(e.code(), "BeginEnumeration"))?;
    loop {
        let mut name = BSTR::new();
        let mut value = VARIANT::default();
        // SAFETY: valid out pointers; the VARIANT is cleared below.
        let next = unsafe {
            object.Next(
                0,
                &mut name,
                &mut value,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if let Err(e) = next {
            // SAFETY: `value` is a valid (possibly empty) VARIANT.
            unsafe {
                let _ = VariantClear(&mut value);
            }
            return Err(map_hresult(e.code(), "IWbemClassObject::Next"));
        }
        // WBEM_S_NO_MORE_DATA is a success code: it shows as an empty name.
        if name.is_empty() {
            break;
        }
        let converted = variant_to_value(&value);
        // SAFETY: `value` was filled by Next and is owned by us.
        unsafe {
            let _ = VariantClear(&mut value);
        }
        row.insert(name.to_string(), converted);
    }
    // SAFETY: matches BeginEnumeration above.
    let _ = unsafe { object.EndEnumeration() };
    Ok(row)
}

fn variant_to_value(variant: &VARIANT) -> WmiValue {
    // SAFETY: reading the union according to its `vt` tag.
    unsafe {
        let inner = &variant.Anonymous.Anonymous;
        let vt = inner.vt;
        if vt.0 & VT_ARRAY.0 != 0 {
            return array_to_value(inner.Anonymous.parray, VARENUM(vt.0 & VT_TYPEMASK.0));
        }
        let data = &inner.Anonymous;
        match vt {
            VT_EMPTY | VT_NULL => WmiValue::Null,
            VT_BOOL => WmiValue::Bool(data.boolVal != VARIANT_FALSE),
            VT_I1 => WmiValue::I64(i64::from(data.cVal)),
            VT_I2 => WmiValue::I64(i64::from(data.iVal)),
            VT_I4 => WmiValue::I64(i64::from(data.lVal)),
            VT_I8 => WmiValue::I64(data.llVal),
            VT_UI1 => WmiValue::U64(u64::from(data.bVal)),
            VT_UI2 => WmiValue::U64(u64::from(data.uiVal)),
            VT_UI4 => WmiValue::U64(u64::from(data.ulVal)),
            VT_UI8 => WmiValue::U64(data.ullVal),
            VT_R4 => WmiValue::F64(f64::from(data.fltVal)),
            VT_R8 => WmiValue::F64(data.dblVal),
            VT_BSTR => WmiValue::String(data.bstrVal.to_string()),
            other => WmiValue::String(format!("<unsupported VARIANT type {}>", other.0)),
        }
    }
}

/// Reads a one-dimensional SAFEARRAY of a supported element type.
///
/// # Safety
/// `array` must be null or a valid SAFEARRAY whose elements are `element`.
unsafe fn array_to_value(array: *mut SAFEARRAY, element: VARENUM) -> WmiValue {
    if array.is_null() {
        return WmiValue::Array(Vec::new());
    }
    // SAFETY: caller guarantees a valid array.
    let (Ok(lower), Ok(upper)) = (unsafe { SafeArrayGetLBound(array, 1) }, unsafe {
        SafeArrayGetUBound(array, 1)
    }) else {
        return WmiValue::Array(Vec::new());
    };
    let mut items = Vec::new();
    for index in lower..=upper {
        // SAFETY: index is within bounds; each branch reads the element
        // type the array declares.
        let item = unsafe {
            match element {
                VT_BSTR => {
                    let mut s = BSTR::new();
                    SafeArrayGetElement(array, &index, (&raw mut s).cast())
                        .map(|()| WmiValue::String(s.to_string()))
                }
                VT_I4 => {
                    let mut v = 0i32;
                    SafeArrayGetElement(array, &index, (&raw mut v).cast())
                        .map(|()| WmiValue::I64(i64::from(v)))
                }
                VT_UI4 => {
                    let mut v = 0u32;
                    SafeArrayGetElement(array, &index, (&raw mut v).cast())
                        .map(|()| WmiValue::U64(u64::from(v)))
                }
                VT_I2 => {
                    let mut v = 0i16;
                    SafeArrayGetElement(array, &index, (&raw mut v).cast())
                        .map(|()| WmiValue::I64(i64::from(v)))
                }
                VT_UI2 => {
                    let mut v = 0u16;
                    SafeArrayGetElement(array, &index, (&raw mut v).cast())
                        .map(|()| WmiValue::U64(u64::from(v)))
                }
                VT_UI1 => {
                    let mut v = 0u8;
                    SafeArrayGetElement(array, &index, (&raw mut v).cast())
                        .map(|()| WmiValue::U64(u64::from(v)))
                }
                VT_BOOL => {
                    let mut v = VARIANT_FALSE;
                    SafeArrayGetElement(array, &index, (&raw mut v).cast())
                        .map(|()| WmiValue::Bool(v != VARIANT_FALSE))
                }
                other => {
                    return WmiValue::String(format!(
                        "<unsupported array element type {}>",
                        other.0
                    ));
                }
            }
        };
        items.push(item.unwrap_or(WmiValue::Null));
    }
    WmiValue::Array(items)
}

/// Turns a COM/WMI error code into a `ProbeError`.
fn map_hresult(hr: HRESULT, context: &str) -> ProbeError {
    // Codes as unsigned for readability (WBEM_E_* = 0x8004xxxx).
    #[allow(clippy::cast_sign_loss)]
    let code = hr.0 as u32;
    match code {
        0x8004_1003 | 0x8007_0005 => ProbeError::AccessDenied,
        0x8004_3001 | 0x8004_1032 => ProbeError::Timeout,
        0x8004_100E => ProbeError::Unavailable(format!("invalid namespace: {context}")),
        0x8007_06BA | 0x8007_06BE | 0x8004_1006 | 0x8004_1014 | 0x8004_1033 => {
            ProbeError::Unavailable(format!("WMI service: {code:#010x} {}", hr.message()))
        }
        _ => ProbeError::Other(format!("{code:#010x} {} ({context})", hr.message())),
    }
}
