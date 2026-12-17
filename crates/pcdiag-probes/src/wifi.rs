//! Wi-Fi state through the WLAN API (`wlanapi.dll`).
//!
//! The DLL is loaded at run time from System32, not imported: Windows
//! editions without the wireless stack (Server Core) have no
//! `wlanapi.dll`, and a load-time import would stop the whole program
//! from starting there.

use std::ffi::c_void;

use pcdiag_core::probe::{WifiInterface, WifiLink};
use pcdiag_core::{ProbeError, ProbeResult};
use windows::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE};
use windows::Win32::NetworkManagement::WiFi::{
    DOT11_BSS_TYPE, DOT11_SSID, WLAN_BSS_LIST, WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO,
    WLAN_INTERFACE_INFO_LIST, WLAN_INTF_OPCODE, WLAN_OPCODE_VALUE_TYPE, dot11_BSS_type_any,
    wlan_interface_state_connected, wlan_intf_opcode_channel_number,
    wlan_intf_opcode_current_connection, wlan_intf_opcode_rssi,
};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::core::{BOOL, GUID, PCSTR, w};

type OpenFn = unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut HANDLE) -> u32;
type CloseFn = unsafe extern "system" fn(HANDLE, *const c_void) -> u32;
type EnumFn =
    unsafe extern "system" fn(HANDLE, *const c_void, *mut *mut WLAN_INTERFACE_INFO_LIST) -> u32;
type QueryFn = unsafe extern "system" fn(
    HANDLE,
    *const GUID,
    WLAN_INTF_OPCODE,
    *const c_void,
    *mut u32,
    *mut *mut c_void,
    *mut WLAN_OPCODE_VALUE_TYPE,
) -> u32;
type BssFn = unsafe extern "system" fn(
    HANDLE,
    *const GUID,
    *const DOT11_SSID,
    DOT11_BSS_TYPE,
    BOOL,
    *const c_void,
    *mut *mut WLAN_BSS_LIST,
) -> u32;
type FreeFn = unsafe extern "system" fn(*const c_void);
/// What `GetProcAddress` returns for a found export.
type Proc = unsafe extern "system" fn() -> isize;

/// `wlanapi.dll` and the functions used, unloaded on drop.
struct Api {
    module: HMODULE,
    open: OpenFn,
    close: CloseFn,
    enumerate: EnumFn,
    query: QueryFn,
    bss_list: BssFn,
    free: FreeFn,
}

impl Drop for Api {
    fn drop(&mut self) {
        // SAFETY: loaded in `load`, freed once; no pointer into it outlives `self`.
        unsafe {
            let _ = FreeLibrary(self.module);
        }
    }
}

impl Api {
    /// `None` when the DLL or a function is missing.
    fn load() -> Option<Self> {
        // SAFETY: a constant name; System32 only, so no planted copy loads.
        let module =
            unsafe { LoadLibraryExW(w!("wlanapi.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
                .ok()?;
        let find = |name: &[u8]| {
            // SAFETY: `name` is NUL-terminated; `module` is loaded.
            unsafe { GetProcAddress(module, PCSTR(name.as_ptr())) }
        };
        let loaded = (|| {
            // SAFETY: each pointer is the documented export of that name,
            // with the signature declared above.
            unsafe {
                Some(Self {
                    module,
                    open: std::mem::transmute::<Proc, OpenFn>(find(b"WlanOpenHandle\0")?),
                    close: std::mem::transmute::<Proc, CloseFn>(find(b"WlanCloseHandle\0")?),
                    enumerate: std::mem::transmute::<Proc, EnumFn>(find(b"WlanEnumInterfaces\0")?),
                    query: std::mem::transmute::<Proc, QueryFn>(find(b"WlanQueryInterface\0")?),
                    bss_list: std::mem::transmute::<Proc, BssFn>(find(b"WlanGetNetworkBssList\0")?),
                    free: std::mem::transmute::<Proc, FreeFn>(find(b"WlanFreeMemory\0")?),
                })
            }
        })();
        if loaded.is_none() {
            // SAFETY: loaded above, nothing from it is kept.
            unsafe {
                let _ = FreeLibrary(module);
            }
        }
        loaded
    }
}

/// A WLAN client handle, closed on drop.
struct Client<'a> {
    api: &'a Api,
    handle: HANDLE,
}

impl Drop for Client<'_> {
    fn drop(&mut self) {
        // SAFETY: opened by WlanOpenHandle, closed once.
        unsafe {
            (self.api.close)(self.handle, std::ptr::null());
        }
    }
}

/// Memory the WLAN API allocated, freed on drop.
struct Owned<'a, T> {
    api: &'a Api,
    ptr: *mut T,
}

impl<T> Drop for Owned<'_, T> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: allocated by the WLAN API, freed once.
            unsafe { (self.api.free)(self.ptr.cast()) };
        }
    }
}

const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
const ERROR_ACCESS_DENIED: u32 = 5;

pub(crate) fn interfaces() -> ProbeResult<Vec<WifiInterface>> {
    let Some(api) = Api::load() else {
        return Ok(Vec::new());
    };
    let mut version = 0u32;
    let mut handle = HANDLE::default();
    // SAFETY: valid out pointers; version 2 = Windows Vista and later.
    let code = unsafe { (api.open)(2, std::ptr::null(), &raw mut version, &raw mut handle) };
    match code {
        0 => {}
        // WLAN AutoConfig not running: no usable Wi-Fi.
        ERROR_SERVICE_NOT_ACTIVE => return Ok(Vec::new()),
        ERROR_ACCESS_DENIED => return Err(ProbeError::AccessDenied),
        other => return Err(ProbeError::Other(format!("WlanOpenHandle: error {other}"))),
    }
    let client = Client { api: &api, handle };
    let mut list = Owned::<WLAN_INTERFACE_INFO_LIST> {
        api: &api,
        ptr: std::ptr::null_mut(),
    };
    // SAFETY: valid handle and out pointer; the list is freed by `Owned`.
    let code = unsafe { (api.enumerate)(client.handle, std::ptr::null(), &raw mut list.ptr) };
    if code != 0 || list.ptr.is_null() {
        return Err(ProbeError::Other(format!(
            "WlanEnumInterfaces: error {code}"
        )));
    }
    // SAFETY: the API returned a list of `dwNumberOfItems` entries.
    let infos: &[WLAN_INTERFACE_INFO] = unsafe {
        let count = (*list.ptr).dwNumberOfItems as usize;
        std::slice::from_raw_parts((&raw const (*list.ptr).InterfaceInfo).cast(), count)
    };
    Ok(infos.iter().map(|info| interface(&client, info)).collect())
}

fn utf16(text: &[u16]) -> String {
    let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    String::from_utf16_lossy(&text[..end])
}

/// Reads one opcode as `T`; `None` when it fails or is too small.
fn query<T: Copy>(client: &Client<'_>, guid: &GUID, opcode: WLAN_INTF_OPCODE) -> Option<T> {
    let mut size = 0u32;
    let mut data = Owned::<c_void> {
        api: client.api,
        ptr: std::ptr::null_mut(),
    };
    // SAFETY: valid handle, GUID and out pointers; the data is freed by `Owned`.
    let code = unsafe {
        (client.api.query)(
            client.handle,
            guid,
            opcode,
            std::ptr::null(),
            &raw mut size,
            &raw mut data.ptr,
            std::ptr::null_mut(),
        )
    };
    if code != 0 || data.ptr.is_null() || (size as usize) < std::mem::size_of::<T>() {
        return None;
    }
    // SAFETY: at least size_of::<T>() bytes of the documented type.
    Some(unsafe { data.ptr.cast::<T>().read_unaligned() })
}

fn interface(client: &Client<'_>, info: &WLAN_INTERFACE_INFO) -> WifiInterface {
    let description = utf16(&info.strInterfaceDescription);
    if info.isState != wlan_interface_state_connected {
        return WifiInterface {
            description,
            link: None,
        };
    }
    let guid = info.InterfaceGuid;
    let Some(connection) =
        query::<WLAN_CONNECTION_ATTRIBUTES>(client, &guid, wlan_intf_opcode_current_connection)
    else {
        return WifiInterface {
            description,
            link: None,
        };
    };
    let assoc = connection.wlanAssociationAttributes;
    let ssid_len = (assoc.dot11Ssid.uSSIDLength as usize).min(32);
    // Withheld SSIDs come back empty.
    let ssid = std::str::from_utf8(&assoc.dot11Ssid.ucSSID[..ssid_len])
        .ok()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let rssi_dbm = query::<i32>(client, &guid, wlan_intf_opcode_rssi);
    let channel = query::<u32>(client, &guid, wlan_intf_opcode_channel_number);
    let frequency_mhz = bss_frequency(client, &guid, assoc.dot11Bssid);
    let generation = match assoc.dot11PhyType.0 {
        7 => Some(4),
        8 => Some(5),
        10 => Some(6),
        11 => Some(7),
        _ => None,
    };
    WifiInterface {
        description,
        link: Some(WifiLink {
            ssid,
            signal_quality: u8::try_from(assoc.wlanSignalQuality.min(100)).unwrap_or(100),
            rssi_dbm,
            channel,
            frequency_mhz,
            generation,
            // Rates are in kbps.
            rx_mbps: assoc.ulRxRate / 1000,
            tx_mbps: assoc.ulTxRate / 1000,
        }),
    }
}

/// Center frequency of the connected access point, from the cached scan
/// list (no new scan is triggered).
fn bss_frequency(client: &Client<'_>, guid: &GUID, bssid: [u8; 6]) -> Option<u32> {
    let mut list = Owned::<WLAN_BSS_LIST> {
        api: client.api,
        ptr: std::ptr::null_mut(),
    };
    // SAFETY: valid handle, GUID and out pointer; freed by `Owned`.
    let code = unsafe {
        (client.api.bss_list)(
            client.handle,
            guid,
            std::ptr::null(),
            dot11_BSS_type_any,
            BOOL(0),
            std::ptr::null(),
            &raw mut list.ptr,
        )
    };
    if code != 0 || list.ptr.is_null() {
        return None;
    }
    // SAFETY: the API returned `dwNumberOfItems` entries.
    let entries = unsafe {
        let count = (*list.ptr).dwNumberOfItems as usize;
        std::slice::from_raw_parts(
            (&raw const (*list.ptr).wlanBssEntries)
                .cast::<windows::Win32::NetworkManagement::WiFi::WLAN_BSS_ENTRY>(),
            count,
        )
    };
    entries
        .iter()
        .find(|e| e.dot11Bssid == bssid)
        .map(|e| e.ulChCenterFrequency / 1000)
}
