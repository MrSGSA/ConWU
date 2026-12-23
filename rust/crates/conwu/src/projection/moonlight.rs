use std::{
    io,
    net::Ipv4Addr,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::Child,
    sync::{mpsc, watch},
};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, HWND, INVALID_HANDLE_VALUE},
    Globalization::{CP_ACP, MultiByteToWideChar},
    System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    },
    UI::WindowsAndMessaging::{
        FindWindowExW, GetPropW, GetWindowThreadProcessId, IsWindow, PostMessageW, WM_CLOSE,
    },
};

use super::{companion, display::DisplayMode, process::DesktopJob};
use crate::model::{ProjectionResolution, ProjectionVideo};

pub(crate) const DESKTOP_PLAYER: &str = "ConWU-Moonlight.exe";
const RESPONSE_LIMIT: usize = 32 * 1024;
// The first launch after a display change or host restart can include
// Sunshine's full hardware encoder probe. This deadline only covers the
// stream process. Discovery, PIN exchange and cancellation remain separate.
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(35);
// GameStream's RTP, FEC and UDP headers also have to fit inside the 1280-byte tunnel MTU.
const VIDEO_PACKET_SIZE: &str = "1120";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct Target {
    pub record: String,
    #[serde(default)]
    pub carrier: String,
    pub device: String,
    pub local: Ipv4Addr,
    pub remote: Ipv4Addr,
    pub interface: u32,
    pub port: u16,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Stage {
    #[default]
    Starting,
    Playing,
    Stopping,
}

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct Report {
    pub available: bool,
    pub target: Option<Target>,
    #[serde(default)]
    pub stage: Stage,
    pub error: Option<String>,
}

fn player_running() -> Result<bool> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    ensure!(
        snapshot != INVALID_HANDLE_VALUE,
        "无法检查 Projection 播放进程"
    );
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    ensure!(
        unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) } != 0,
        "无法读取 Windows 进程列表"
    );
    loop {
        let end = entry
            .szExeFile
            .iter()
            .position(|&ch| ch == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
        if name.eq_ignore_ascii_case(DESKTOP_PLAYER) {
            return Ok(true);
        }
        if unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) } == 0 {
            let error = io::Error::last_os_error();
            ensure!(
                error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32),
                "无法检查 Projection 播放进程：{error}"
            );
            return Ok(false);
        }
    }
}

fn app_names(output: &[u8]) -> Result<String> {
    if let Ok(text) = std::str::from_utf8(output) {
        return Ok(text.to_owned());
    }
    let count = unsafe {
        MultiByteToWideChar(
            CP_ACP,
            0,
            output.as_ptr(),
            output.len() as i32,
            std::ptr::null_mut(),
            0,
        )
    };
    ensure!(count > 0, "无法读取 Moonlight 应用列表编码");
    let mut chars = vec![0u16; count as usize];
    ensure!(
        unsafe {
            MultiByteToWideChar(
                CP_ACP,
                0,
                output.as_ptr(),
                output.len() as i32,
                chars.as_mut_ptr(),
                count,
            )
        } == count,
        "Moonlight 应用列表转码失败"
    );
    Ok(String::from_utf16_lossy(&chars))
}

fn desktop_app(names: &str) -> Result<&str> {
    let valid = |name: &&str| {
        !name.starts_with('-') && name.len() <= 256 && !name.chars().any(char::is_control)
    };
    let names = || names.lines().map(str::trim).filter(valid);
    if let Some(name) = names().find(|name| name.eq_ignore_ascii_case("Desktop") || *name == "桌面")
    {
        return Ok(name);
    }
    let mut desktops = names().filter(|name| {
        name.contains("桌面")
            || name
                .split(|ch: char| !ch.is_ascii_alphanumeric())
                .any(|part| part.eq_ignore_ascii_case("desktop"))
    });
    let name = desktops
        .next()
        .context("请在 Sunshine 中发布一个桌面应用")?;
    ensure!(
        desktops.next().is_none(),
        "有多个桌面应用，请在 Sunshine 中使用 Desktop 或桌面作为默认应用名"
    );
    Ok(name)
}

async fn list_apps(
    job: &DesktopJob,
    program: &Path,
    directory: &Path,
    address: &str,
) -> Result<Option<String>> {
    let mut command = job.spawn(program, directory, &["list", address], Stdio::piped(), &[])?;
    let mut output = Vec::new();
    command
        .stdout
        .take()
        .context("无法读取 Moonlight 应用列表")?
        .take(RESPONSE_LIMIT as u64 + 1)
        .read_to_end(&mut output)
        .await?;
    ensure!(output.len() <= RESPONSE_LIMIT, "Moonlight 应用列表过大");
    let status = command.wait().await?;
    if status.code() == Some(-1) {
        return Ok(None); // Unpaired. Our deadline precedes Moonlight's 30 s discovery timeout.
    }
    ensure!(status.success(), "Moonlight 未能读取应用列表");
    Ok(Some(app_names(&output)?))
}

pub(crate) fn surface_open(surface: usize) -> bool {
    unsafe { IsWindow(surface as HWND) != 0 }
}

fn embedded_window(surface: usize, pid: u32) -> Option<usize> {
    let property: Vec<u16> = "ConWU.Projection.Moonlight".encode_utf16().chain(Some(0)).collect();
    let mut child = std::ptr::null_mut();
    loop {
        child = unsafe { FindWindowExW(surface as HWND, child, std::ptr::null(), std::ptr::null()) };
        if child.is_null() {
            return None;
        }
        let mut owner = 0;
        unsafe { GetWindowThreadProcessId(child, &mut owner) };
        if owner == pid && unsafe { !GetPropW(child, property.as_ptr()).is_null() } {
            return Some(child as usize);
        }
    }
}

async fn close_player(child: &mut Child, pid: u32, surface: usize) {
    if let Some(window) = embedded_window(surface, pid) {
        unsafe { PostMessageW(window as HWND, WM_CLOSE, 0, 0) };
        // Keep the final frame alive while Moonlight drains teardown and the
        // desktop panel acknowledges the frozen window.
        let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    }
}

fn window_flag(window: usize, property: &str) -> bool {
    let property: Vec<u16> = property.encode_utf16().chain(Some(0)).collect();
    unsafe { !GetPropW(window as HWND, property.as_ptr()).is_null() }
}

async fn connect_first_time(
    job: &DesktopJob,
    program: &Path,
    directory: &Path,
    address: &str,
    route: &companion::Route,
) -> Result<()> {
    let mut child = job.spawn(
        program,
        directory,
        &["pair", address],
        Stdio::piped(),
        &[("CONWU_PROJECTION_PAIR", "1")],
    )?;
    let output = child.stdout.take().context("无法读取 Projection 自动连接结果")?;
    let mut output = BufReader::new(output.take(24));
    let mut line = zeroize::Zeroizing::new(String::new());
    tokio::time::timeout(Duration::from_secs(16), output.read_line(&mut line))
        .await
        .context("等待对端自动连接握手超时")??;
    let pin = line.trim_end().strip_prefix("PIN ")
        .filter(|pin| pin.len() == 4 && pin.bytes().all(|digit| digit.is_ascii_digit()))
        .context("Projection 未返回有效的自动连接握手")?;
    companion::approve(route, pin.to_owned()).await.context("Projection 自动连接未能完成")?;
    let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .context("Projection 自动连接握手超时")??;
    ensure!(status.success(), "Projection 自动连接未能完成，请检查两端授权");
    Ok(())
}

pub(crate) struct PlayerSession {
    pub(crate) progress: watch::Sender<Stage>,
    pub(crate) stop: CancellationToken,
    pub(crate) companion: companion::Route,
    pub(crate) drops: mpsc::Sender<(Target, companion::DroppedFiles)>,
}

fn player_scope(target: &Target, address: &str, identity: &str) -> Result<String> {
    let scope = serde_json::to_vec(&(&target.record, &target.device, address, identity))?;
    Ok(hex::encode(&conwu_core::crypto::hash(&scope)[..16]))
}

pub(crate) async fn play(
    program: PathBuf,
    directory: PathBuf,
    target: Target,
    video: ProjectionVideo,
    surface: usize,
    PlayerSession { progress, stop, companion, drops }: PlayerSession,
) -> Result<()> {
    ensure!(program.file_name().is_some_and(|name| name == DESKTOP_PLAYER), "当前安装缺少支持同窗播放的 Projection 组件");
    ensure!(surface_open(surface), "ConWU 桌面播放区已关闭");
    ensure!(!player_running()?, "请先结束当前 Projection 串流");
    video.validate()?;
    // Moonlight indexes hosts by address before checking the UUID. A replaced
    // Sunshine identity at the same virtual address otherwise polls forever.
    let job = DesktopJob::new()?;
    let address = format!("{}:{}", target.remote, target.port);
    let info = super::sunshine::game_stream_info(target.local, target.remote, target.port);
    let display = DisplayMode::read(Some(surface));
    let dimensions = async {
        match video.resolution_mode {
            ProjectionResolution::Local => display.as_ref().map_err(|error| anyhow::anyhow!("{error}"))?.stream_size(),
            ProjectionResolution::Peer => companion::display(&companion).await?.stream_size(),
            ProjectionResolution::Custom => Ok((video.width, video.height)),
        }
    };
    let ((_, identity), (width, height)) = tokio::select! {
        biased;
        _ = stop.cancelled() => return Ok(()),
        result = async { tokio::try_join!(info, dimensions) } => result?,
    };
    let directory = directory.join(player_scope(&target, &address, &identity)?);
    crate::store::reject_link(directory.parent().unwrap())?;
    let existing_profile = directory.try_exists()?;
    std::fs::create_dir_all(&directory)?;
    crate::store::reject_link(&directory)?;
    let directory = directory.as_path();
    super::write_state(directory, "portable.dat", b"")?;
    let applications = || async {
        tokio::time::timeout(Duration::from_secs(12), list_apps(&job, &program, directory, &address))
            .await.context("Moonlight 获取对端应用列表超时，请检查对端 Sunshine 状态")?
    };
    // A fresh portable profile cannot already be paired. Skip the two
    // extra list processes on first use. Existing profiles still check the
    // live app list, including when the other end has revoked pairing.
    let names = if existing_profile {
        tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            result = applications() => result?,
        }
    } else {
        None
    };
    let app = if let Some(names) = names.as_deref() {
        desktop_app(names)?
    } else {
        tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            result = connect_first_time(&job, &program, directory, &address, &companion) => result?,
        }
        // The bundled host publishes Desktop. The streaming client still
        // verifies pairing and looks up this exact app on the live host.
        "Desktop"
    };
    if stop.is_cancelled() {
        return Ok(());
    }
    let resolution = format!("{width}x{height}");
    let fps = video.fps.to_string();
    let bitrate = video.bitrate_kbps(width, height).to_string();
    let mut arguments = vec![
        "stream",
        &address,
        app,
        "--resolution",
        &resolution,
        "--fps",
        &fps,
        "--bitrate",
        &bitrate,
        "--packet-size",
        VIDEO_PACKET_SIZE,
        "--video-codec",
        "auto",
        "--display-mode",
        "windowed",
        // Moonlight only grabs the keyboard while mouse capture is active.
        // Releasing the mouse or losing focus restores local system shortcuts.
        "--capture-system-keys",
        "always",
    ];
    if display.is_ok_and(|display| {
        display.refresh_hz > 1 && u32::from(video.fps) <= display.refresh_hz + 1
    }) {
        arguments.extend(["--vsync", "--frame-pacing"]);
    }
    ensure!(surface_open(surface), "ConWU 桌面播放区已关闭");
    let carrier = match target.carrier.as_str() {
        "mimic" => "Mimic", "phantun" => "Phantun", "tcp" => "TCP", "conwutun" => "Conwutun", _ => "Unknown",
    };
    let mut player = job.spawn(
        &program, directory, &arguments, Stdio::piped(),
        &[("CONWU_PROJECTION_SURFACE", &surface.to_string()), ("CONWU_PROJECTION_CARRIER", carrier)],
    )?;
    let pid = player.id().context("Projection 播放进程未启动")?;
    if let Some(output) = player.stdout.take() {
        tokio::spawn(read_file_drops(output, target.clone(), drops));
    }
    let deadline = tokio::time::Instant::now() + FIRST_FRAME_TIMEOUT;
    let mut window_check = tokio::time::interval(Duration::from_millis(25));
    window_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut started = false;
    let mut ending = false;
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => {
                progress.send_replace(Stage::Stopping);
                close_player(&mut player, pid, surface).await;
                return Ok(());
            }
            status = player.wait() => {
                if !status?.success() {
                    bail!("Projection 串流已退出，请检查对端状态");
                }
                return Ok(());
            }
            _ = window_check.tick(), if !ending => {
                if let Some(window) = embedded_window(surface, pid) {
                    if window_flag(window, "ConWU.Projection.Stopping") {
                        ending = true;
                        progress.send_replace(Stage::Stopping);
                    } else if !started && !window_flag(window, "ConWU.Projection.WaitForFrame") {
                        started = true;
                        window_check = tokio::time::interval(Duration::from_millis(150));
                        window_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                        progress.send_replace(Stage::Playing);
                    }
                }
                if !started && !ending && tokio::time::Instant::now() >= deadline {
                    close_player(&mut player, pid, surface).await;
                    bail!("串流首帧等待超时，请检查对机显示器和 Sunshine 编码器状态");
                }
            }
        }
    }
}

async fn read_file_drops(output: tokio::process::ChildStdout, target: Target, drops: mpsc::Sender<(Target, companion::DroppedFiles)>) {
    const LIMIT: u64 = 128 * 1024;
    let mut reader = BufReader::new(output);
    let mut line = Vec::new();
    loop {
        line.clear();
        let Ok(length) = (&mut reader).take(LIMIT + 1).read_until(b'\n', &mut line).await else { break };
        if length == 0 || length as u64 > LIMIT {
            break;
        }
        let Some(payload) = line.strip_prefix(b"CONWU_FILES ") else { continue };
        let Ok(batch) = serde_json::from_slice::<companion::DroppedFiles>(payload) else { continue };
        if (1..=64).contains(&batch.files.len()) && batch.files.iter().all(|path| path.is_absolute()) {
            let _ = drops.try_send((target.clone(), batch));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reused_addresses_do_not_reuse_a_different_sunshine_identity() -> Result<()> {
        let mut target = Target {
            record: "network-a".into(), carrier: "conwutun".into(), device: "pc-a".into(),
            local: "10.1.0.1".parse()?, remote: "10.1.0.2".parse()?, interface: 1, port: 48289,
        };
        let addr = "10.1.0.2:48289";
        let original = player_scope(&target, addr, "host-a")?;
        assert_eq!(original, player_scope(&target, addr, "host-a")?);
        assert_ne!(original, player_scope(&target, addr, "host-b")?);
        assert_ne!(original, player_scope(&target, "10.1.0.2:48290", "host-a")?);
        target.device = "pc-b".into();
        assert_ne!(original, player_scope(&target, addr, "host-a")?);
        target.device = "pc-a".into();
        target.record = "network-b".into();
        assert_ne!(original, player_scope(&target, addr, "host-a")?);
        Ok(())
    }

    #[test]
    fn desktop_selection_prefers_the_named_desktop_and_rejects_an_ambiguous_list() {
        assert_eq!(
            desktop_app("Steam\nAkane-Desktop\n").unwrap(),
            "Akane-Desktop"
        );
        assert_eq!(
            desktop_app("Gaming Desktop\nDesktop\r\n").unwrap(),
            "Desktop"
        );
        assert_eq!(desktop_app("桌面\r\nSteam\n").unwrap(), "桌面");
        assert!(desktop_app("-Desktop\nSteam Desktop\nRemote Desktop\n").is_err());
        assert!(desktop_app("Steam\n").is_err());
    }
}
