//! Separate the interactive privileged host from the tray. The authenticated
//! local service is the only source of bindings. Neither commands, paths,
//! device keys nor input packets can be supplied through this interface.
use std::{path::PathBuf, time::{Duration, Instant}};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
    System::Threading::{GetCurrentProcess, OpenProcessToken, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW},
    UI::Shell::FOLDERID_ProgramData,
};

use super::{companion, host_task, sunshine::{Binding, Hosts, Report}};

const LEASE: Duration = Duration::from_secs(3);
const MAX_BINDINGS: usize = 32;

#[derive(Serialize, Deserialize)]
pub(crate) struct Approval {
    pub binding: Binding,
    pub pin: String,
}

impl Approval {
    fn matches(&self, allowed: &[Binding]) -> bool {
        self.pin.len() == 4 && self.pin.bytes().all(|d| d.is_ascii_digit())
            && allowed.contains(&self.binding)
    }
}

#[derive(Default)]
pub(super) struct Broker {
    requested: Option<Instant>,
    seen: Option<Instant>,
    reports: Vec<Report>,
    approvals: Vec<Approval>,
}

impl Broker {
    pub(super) fn tray(&mut self, input: &Value) -> Result<Option<Vec<Report>>> {
        if input["hostRequested"] != true {
            *self = Self::default();
            return Ok(None);
        }
        self.requested = Some(Instant::now());
        if self.seen.is_none_or(|t| t.elapsed() >= LEASE) {
            self.approvals.clear();
            return Ok(None);
        }
        let pins: Vec<Approval> = serde_json::from_value(input["hostPins"].clone())?;
        ensure!(pins.len() <= MAX_BINDINGS, "本机配对请求过多");
        for pin in pins {
            if self.approvals.len() < MAX_BINDINGS &&
                !self.approvals.iter().any(|a| a.binding == pin.binding) {
                self.approvals.push(pin);
            }
        }
        Ok(Some(self.reports.clone()))
    }

    pub(super) fn report(&mut self, input: &Value, bindings: Vec<Binding>) -> Result<Value> {
        if self.requested.is_none_or(|t| t.elapsed() >= LEASE) || bindings.is_empty() {
            *self = Self::default();
            return Ok(json!({"ok":true,"stop":true}));
        }
        let mut reports: Vec<Report> = serde_json::from_value(input["reports"].clone())?;
        ensure!(reports.len() <= MAX_BINDINGS, "被控端状态过多");
        reports.retain(|report| bindings.contains(&report.binding));
        self.reports = reports;
        self.seen = Some(Instant::now());
        let approvals = std::mem::take(&mut self.approvals).into_iter()
            .filter(|pin| pin.matches(&bindings)).collect::<Vec<_>>();
        Ok(json!({"ok":true,"bindings":bindings,"approvals":approvals}))
    }
}

fn elevated(process: HANDLE) -> bool {
    let mut token = std::ptr::null_mut();
    unsafe {
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut info = TOKEN_ELEVATION::default();
        let mut len = 0;
        let ok = GetTokenInformation(token, TokenElevation, (&mut info as *mut TOKEN_ELEVATION).cast(),
            size_of_val(&info) as u32, &mut len);
        CloseHandle(token);
        ok != 0 && info.TokenIsElevated != 0
    }
}

pub(crate) fn verify_client(pipe: HANDLE) -> Result<()> {
    use std::{ffi::OsString, os::windows::{ffi::OsStringExt, io::{OwnedHandle, FromRawHandle, AsRawHandle}}};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetNamedPipeClientProcessId(pipe: HANDLE, pid: *mut u32) -> i32;
    }
    let mut pid = 0;
    ensure!(unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } != 0 && pid != 0, "无法确认被控端进程");
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    ensure!(!raw.is_null(), "被控端进程不可用");
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut image = vec![0u16; 32768];
    let mut count = image.len() as u32;
    ensure!(elevated(process.as_raw_handle()) && unsafe {
        QueryFullProcessImageNameW(process.as_raw_handle(), 0, image.as_mut_ptr(), &mut count)
    } != 0, "被控端未获管理员授权");
    let path = PathBuf::from(OsString::from_wide(&image[..count as usize]));
    ensure!(path.canonicalize()? == host_task::installed_app()?.canonicalize()?, "非已安装的被控端");
    Ok(())
}

fn protected_data() -> Result<PathBuf> {
    let root = companion::known_folder(&FOLDERID_ProgramData).context("无法确认后台数据目录")?;
    let data = match crate::instance::validation() {
        Some(id) => root.join("ConWU-Validation").join(id),
        None => root.join("ConWU"),
    };
    for parent in data.ancestors() { crate::store::reject_link(parent)?; }
    let auth = data.join("ui-user.sid");
    crate::store::reject_link(&auth)?;
    ensure!(std::fs::metadata(&auth)?.len() <= 256 &&
        std::fs::read_to_string(auth)?.trim() == crate::store::current_sid()?, "交互账户未获安装授权");
    Ok(data)
}

pub(crate) async fn run() -> Result<()> {
    ensure!(elevated(unsafe { GetCurrentProcess() }), "当前登录账户没有管理员权限");
    let app = host_task::installed_app()?;
    ensure!(std::env::current_exe()?.canonicalize()? == app.canonicalize()?, "被控端入口不符");
    let program = app.parent().context("安装目录无效")?.join(r"components\projection\sunshine\sunshine.exe");
    for part in program.ancestors() { crate::store::reject_link(part)?; }
    ensure!(program.is_file(), "随包 Sunshine 不可用");
    let data = protected_data()?;
    let mut hosts = Hosts::default();
    loop {
        let request = json!({"method":"projection-host","reports":hosts.reports()});
        // The pipe client checks the SCM process ID before writing anything.
        let work = tokio::time::timeout(Duration::from_secs(2), crate::control::call(&data,&request)).await??;
        ensure!(work["ok"] == true, "Projection 后台未就绪");
        if work["stop"] == true { return Ok(()); }
        let bindings: Vec<Binding> = serde_json::from_value(work["bindings"].clone())?;
        ensure!(!bindings.is_empty() && bindings.len() <= MAX_BINDINGS, "无有效的设备授权");
        let approvals: Vec<Approval> = serde_json::from_value(work["approvals"].clone())?;
        hosts.synchronize(&data, &program, bindings, true);
        for approval in approvals {
            let b = approval.binding;
            if let Some(channel) = hosts.pairing_for(&b.record, b.local, b.remote) {
                let _ = channel.try_send(approval.pin);
            }
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_cannot_outlive_authorization_or_reuse_a_pin_on_another_binding() -> Result<()> {
        let mut broker = Broker::default();
        let b = Binding{record:"a".into(),network:"net".into(),local:"10.0.1.1".parse()?,remote:"10.0.1.2".parse()?};
        let status = json!({"reports":[]});
        assert_eq!(broker.report(&status,vec![b.clone()])?["stop"],true);
        assert!(broker.tray(&json!({"hostRequested":true,"hostPins":[]}))?.is_none());
        broker.report(&status,vec![b.clone()])?;
        let mut wrong = b.clone();
        wrong.network = "old".into();
        broker.tray(&json!({"hostRequested":true,"hostPins":[{"binding":wrong,"pin":"1234"}]}))?;
        assert_eq!(broker.report(&status,vec![b.clone()])?["approvals"],json!([]));
        broker.tray(&json!({"hostRequested":true,"hostPins":[{"binding":b,"pin":"1234"}]}))?;
        assert_eq!(broker.report(&status,vec![b.clone()])?["approvals"][0]["pin"],"1234");
        assert_eq!(broker.report(&status,vec![b.clone()])?["approvals"],json!([]));
        broker.requested = Instant::now().checked_sub(LEASE);
        assert_eq!(broker.report(&status,vec![b])?["stop"],true);
        Ok(())
    }
}
