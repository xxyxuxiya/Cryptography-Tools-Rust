//! 平台相关的窗口界面：Windows 与 Linux 各自独立实现标题栏和初始窗口尺寸。

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub(super) use windows::initial_window_size;

#[cfg(not(target_os = "windows"))]
mod linux;
#[cfg(not(target_os = "windows"))]
pub(super) use linux::initial_window_size;
