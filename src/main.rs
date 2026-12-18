//! 应用入口：声明模块并启动 GPUI 界面。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod crypto;
mod ui;

fn main() {
    ui::run();
}
