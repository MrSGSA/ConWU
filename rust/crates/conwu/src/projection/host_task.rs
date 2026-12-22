//! Windows Installer provisions a single, visible on-demand action. Only the
//! installed host is elevated. The interactive tray, browser, player and file
//! transfer code keep the user's normal token.
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};
use windows::{
    Win32::System::{
        Com::{CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize},
        TaskScheduler::{ITaskFolder, ITaskService, TASK_CREATE_OR_UPDATE, TASK_DONT_ADD_PRINCIPAL_ACE, TASK_LOGON_INTERACTIVE_TOKEN, TaskScheduler},
        Variant::VARIANT,
    },
    core::BSTR,
};
use windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles;

use crate::{instance, store};

fn task_name() -> BSTR {
    BSTR::from(format!("ConWU Projection Host ({})", instance::service_name()).as_str())
}

fn with_folder<T>(op: impl FnOnce(ITaskFolder) -> Result<T>) -> Result<T> {
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) { unsafe { CoUninitialize() } }
    }
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        let _apartment = Apartment;
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        let empty = VARIANT::default();
        service.Connect(&empty, &empty, &empty, &empty)?;
        op(service.GetFolder(&BSTR::from("\\"))?)
    }
}

pub(super) fn installed_app() -> Result<PathBuf> {
    ensure!(cfg!(all(feature="production",feature="local-install")), "仅支持已安装版本");
    let root = super::companion::known_folder(&FOLDERID_ProgramFiles).context("无法确认安装位置")?;
    let dir = match instance::validation() {
        Some(id) => root.join("StreamLink-Validation").join(id).join("msi"),
        None => root.join("StreamLink"),
    };
    let app = dir.join(r"app\ConWU.exe");
    for ancestor in app.ancestors() { store::reject_link(ancestor)?; }
    ensure!(app.is_file(), "未安装 Projection 被控端");
    Ok(app)
}

fn definition(app: &Path, sid: &str) -> Result<String> {
    crate::installer::validate_sid(sid)?;
    let application = app.to_str().context("安装位置编码无效")?;
    ensure!(app.is_absolute() && !application.contains(['<','>','&','"','%','$','\r','\n']), "安装路径含不支持的字符");
    let directory = app.parent().and_then(Path::to_str).context("安装路径无效")?;
    let prefix = instance::validation().map(|id| format!("--validation-instance {id} ")).unwrap_or_default();
    Ok(format!(r#"<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>ConWU Projection 被控端。仅处理当前登录用户已授权的远程控制会话。</Description></RegistrationInfo>
<Principals><Principal id="Owner"><UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>
<Actions Context="Owner"><Exec><Command>{application}</Command><Arguments>{prefix}projection-host</Arguments><WorkingDirectory>{directory}</WorkingDirectory></Exec></Actions>
</Task>"#))
}

// Called only by the successful MSI commit action. No password is stored,
// no logon trigger is installed and the authorized SID cannot edit the task.
pub(crate) fn provision(sid: &str) -> Result<()> {
    ensure!(store::current_sid()? == "S-1-5-18", "仅允许安装服务配置 Projection");
    let exe = installed_app()?;
    ensure!(std::env::current_exe()?.canonicalize()? == exe.canonicalize()?, "安装入口不符");
    let xml = definition(&exe, sid)?;
    let acl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;{sid})");
    with_folder(|folder| {
        unsafe {
            folder.RegisterTask(&task_name(), &BSTR::from(xml.as_str()),
                TASK_CREATE_OR_UPDATE.0 | TASK_DONT_ADD_PRINCIPAL_ACE.0, &VARIANT::from(sid),
                &VARIANT::default(), TASK_LOGON_INTERACTIVE_TOKEN, &VARIANT::from(acl.as_str()))?;
        }
        Ok(())
    })
}

pub(crate) fn remove() -> Result<()> {
    ensure!(store::current_sid()? == "S-1-5-18", "仅允许安装服务移除 Projection 启动项");
    with_folder(|folder| {
        let name = task_name();
        if let Ok(task) = unsafe { folder.GetTask(&name) } {
            let _ = unsafe { task.Stop(0) };
            unsafe { folder.DeleteTask(&name, 0)?; }
        }
        Ok(())
    })
}

pub(crate) fn start() -> Result<()> {
    let exe = installed_app()?;
    let launcher = exe.parent().and_then(Path::parent).context("安装路径无效")?.join("ConWU.exe");
    let current = std::env::current_exe()?.canonicalize()?;
    ensure!(current == exe.canonicalize()? || current == launcher.canonicalize()?, "非安装版托盘");
    with_folder(|folder| {
        unsafe { folder.GetTask(&task_name())?.Run(&VARIANT::default())?; }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_interactive_host_has_no_logon_trigger_or_parameter_substitution() -> Result<()> {
        let file = Path::new(r"C:\Program Files\StreamLink\app\ConWU.exe");
        let sid = "S-1-5-21-1-2-3-1001";
        let xml = definition(file, sid)?;
        let doc = roxmltree::Document::parse(&xml)?;
        let value = |name: &str| doc.descendants().find(|n| n.tag_name().name()==name).and_then(|node|node.text());
        assert_eq!(value("Command"), file.to_str());
        assert_eq!(value("UserId"), Some(sid));
        assert_eq!(value("LogonType"), Some("InteractiveToken"));
        assert_eq!(value("RunLevel"), Some("HighestAvailable"));
        assert_eq!(value("Arguments"), Some("projection-host"));
        assert_eq!(value("Hidden"), Some("false"));
        assert!(!xml.contains("<Triggers") && !xml.contains("$("));
        assert!(definition(file, "S-1-5-18").is_err());
        assert!(definition(Path::new(r"C:\$(Arg0)\app.exe"), sid).is_err());
        Ok(())
    }
}
