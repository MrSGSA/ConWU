//! Local Windows service broker. Interactive users can open the panel without
//! gaining read access to the service's identities or DPAPI documents.
#[cfg(windows)]
mod windows {
    use anyhow::{Context, Result, ensure};
    use serde_json::{Value, json};
    use std::{os::windows::io::AsRawHandle, path::Path, sync::Arc};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions},
    };
    pub fn name(data: &Path) -> Result<String> {
        let path = std::path::absolute(data)?
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .replace('/', "\\")
            .to_ascii_lowercase();
        Ok(format!(
            r"\\.\pipe\ConWU.Rust.Control.{}",
            &hex::encode(conwu_core::crypto::hash(path.as_bytes()))[..24]
        ))
    }
    fn server(name: &str, sid: &str, first: bool) -> Result<NamedPipeServer> {
        ensure!(
            sid.starts_with("S-1-")
                && sid.len() <= 192
                && sid
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'S' | b'-')),
            "交互用户SID无效"
        );
        use windows_sys::Win32::{Foundation::LocalFree, Security::SECURITY_ATTRIBUTES};
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                s: *const u16,
                rev: u32,
                out: *mut *mut std::ffi::c_void,
                size: *mut u32,
            ) -> i32;
        }
        let text = format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{sid})")
            .encode_utf16()
            .chain(Some(0))
            .collect::<Vec<_>>();
        let mut sd = std::ptr::null_mut();
        ensure!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            } != 0,
            "无法设置本机控制管道权限"
        );
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let result = unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .max_instances(64)
                .create_with_security_attributes_raw(
                    name,
                    (&attributes as *const SECURITY_ATTRIBUTES)
                        .cast_mut()
                        .cast(),
                )
        };
        unsafe { LocalFree(sd) };
        Ok(result?)
    }
    pub fn start(panel: Arc<crate::web::Panel>) -> Result<()> {
        let path = panel.app.store.checked_file("ui-user.sid")?;
        let sid = if path.exists() {
            ensure!(std::fs::metadata(&path)?.len() <= 256, "授权SID文件过大");
            std::fs::read_to_string(path)?.trim().to_owned()
        } else {
            crate::store::current_sid()?
        };
        let pipe_name = name(&panel.app.store.root)?;
        // A pool remains posted even during a burst of slow status reads.
        // Reserve additional instances for replacement before processing I/O.
        let listeners = (0..4)
            .map(|i| server(&pipe_name, &sid, i == 0))
            .collect::<Result<Vec<_>>>()?;
        let gate = Arc::new(tokio::sync::Semaphore::new(32));
        for mut listener in listeners {
            let panel = panel.clone();
            let gate = gate.clone();
            let tracker = panel.app.engine.tracker.clone();
            let tasks = tracker.clone();
            let cancel = panel.app.engine.cancel.clone();
            let pipe_name = pipe_name.clone();
            let sid = sid.clone();
            tracker.spawn(async move {
                loop {
                    let connected=tokio::select!{
                        biased;
                        _=cancel.cancelled()=>return,
                        r=listener.connect()=>r.is_ok()
                    };
                    let mut delay=5;
                    let next=loop {
                        match server(&pipe_name,&sid,false) {
                            Ok(next)=>break next,
                            Err(error)=>{
                                tracing::warn!(%error,"本地控制管道正在补充实例");
                                tokio::select!{
                                    _=cancel.cancelled()=>return,
                                    _=tokio::time::sleep(std::time::Duration::from_millis(delay))=>{}
                                }
                                delay=(delay*2).min(250);
                            }
                        }
                    };
                    let io=std::mem::replace(&mut listener,next);
                    if !connected {continue;}
                    let panel=panel.clone();
                    let gate=gate.clone();
                    let stop=cancel.clone();
                    tasks.spawn(async move {
                        let timeout=std::time::Duration::from_secs(5);
                        tokio::select!{
                            _=stop.cancelled()=>{},
                            _=tokio::time::timeout(timeout,handle(io,panel,gate))=>{}
                        }
                    });
                }
            });
        }
        Ok(())
    }

    fn dispatch(panel: &crate::web::Panel, input: Value) -> Result<Value> {
        if input["method"] == "projection-desktop" {
            panel.app.projection_local(&input).map(|mut reply| {
                reply["panelOrigin"] = json!(panel.origin);
                if reply["openDesktop"] == true {
                    reply["desktopUrl"] = json!(panel.link());
                }
                reply
            })
        } else if matches!(
            input["method"].as_str(),
            Some("projection-access" | "projection-listeners" | "projection-host")
        ) {
            panel.app.projection_local(&input)
        } else if input["method"] == "panel-origin" {
            Ok(json!({"origin":panel.origin}))
        } else if input["method"] == "open" {
            Ok(json!({"ok":true,"url":panel.link()}))
        } else if input["method"] == "status" {
            Ok(panel.app.reply(
                input["networkId"].as_str().unwrap_or(""),
                input["operationId"].as_str(),
            ))
        } else if input["method"] == "punch-diagnostics" {
            panel.app.punch_diagnostics(input["round"].as_str())
        } else {
            panel.app.submit(input)
        }
    }
    async fn handle(
        mut io: NamedPipeServer,
        panel: Arc<crate::web::Panel>,
        gate: Arc<tokio::sync::Semaphore>,
    ) -> Result<()> {
        // Never let idle connections occupy the pool for longer than the
        // client's busy-pipe retry window. Local requests fit in 256 KiB.
        let bytes = tokio::time::timeout(std::time::Duration::from_millis(900), async {
            let size = io.read_u32_le().await? as usize;
            ensure!(size <= 262144, "本机命令过大");
            let mut bytes = vec![0; size];
            io.read_exact(&mut bytes).await?;
            Ok::<_, anyhow::Error>(bytes)
        })
        .await??;
        let input: Value = serde_json::from_slice(&bytes)?;
        if input["method"] == "projection-host" {
            crate::projection::host::verify_client(io.as_raw_handle())?;
        }
        let stop = input["method"] == "stop";
        let reply = if stop {
            // Same bootstrap authorization as /api/stop. No DB, listener,
            // adapter lock or operation queue on the process stop path.
            let valid = conwu_core::crypto::eq(
                input["secret"].as_str().unwrap_or("").as_bytes(),
                panel.bootstrap.as_bytes(),
            );
            let reply = serde_json::to_vec(&json!({"ok":valid}))?;
            io.write_u32_le(reply.len() as u32).await?;
            io.write_all(&reply).await?;
            if valid {
                panel.app.engine.cancel.cancel();
            }
            return Ok(());
        } else {
            let permit = gate.acquire_owned().await?;
            // Status reads may touch native service state and synchronous
            // locks. Bound concurrent work even if the client disappears.
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let result = dispatch(&panel, input)
                    .unwrap_or_else(|e| json!({"ok":false,"error":e.to_string()}));
                serde_json::to_vec(&result)
            })
            .await??
        };
        ensure!(reply.len() <= 8 * 1024 * 1024, "后台回复过大");
        io.write_u32_le(reply.len() as u32).await?;
        io.write_all(&reply).await?;
        Ok(())
    }

    async fn connect(pipe_name: &str) -> Result<tokio::net::windows::named_pipe::NamedPipeClient> {
        let until = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut delay = 5;
        loop {
            match ClientOptions::new().open(pipe_name) {
                Ok(client) => return Ok(client),
                Err(e) if e.raw_os_error() == Some(231) && tokio::time::Instant::now() < until => {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    delay = (delay * 2).min(80);
                }
                Err(e) => return Err(e).context("未找到本机 ConWU 服务控制通道"),
            }
        }
    }

    pub async fn call(data: &Path, request: &Value) -> Result<Value> {
        let pipe_name = name(data)?;
        let mut io = connect(&pipe_name).await?;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetNamedPipeServerProcessId(pipe: *mut std::ffi::c_void, pid: *mut u32) -> i32;
        }
        let mut actual = 0;
        ensure!(
            unsafe { GetNamedPipeServerProcessId(io.as_raw_handle(), &mut actual) } != 0,
            "无法验证后台服务进程"
        );
        use windows_service::{
            service::ServiceAccess,
            service_manager::{ServiceManager, ServiceManagerAccess},
        };
        {
            let manager =
                ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
            let service = manager
                .open_service(crate::instance::service_name(), ServiceAccess::QUERY_STATUS)?;
            ensure!(
                service.query_status()?.process_id == Some(actual),
                "控制管道不属于已安装的 ConWU 服务"
            );
        }
        let task = async {
            let bytes = serde_json::to_vec(request)?;
            ensure!(bytes.len() <= 262144, "本机命令过大");
            io.write_u32_le(bytes.len() as u32).await?;
            io.write_all(&bytes).await?;
            let size = io.read_u32_le().await? as usize;
            ensure!(size <= 8 * 1024 * 1024, "后台回复过大");
            let mut bytes = vec![0; size];
            io.read_exact(&mut bytes).await?;
            Ok::<Value, anyhow::Error>(serde_json::from_slice(&bytes)?)
        };
        tokio::time::timeout(std::time::Duration::from_secs(6), task).await?
    }
}
#[cfg(windows)]
pub use windows::*;
