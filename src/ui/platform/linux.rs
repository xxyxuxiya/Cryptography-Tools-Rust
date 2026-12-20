//! Linux 窗口标题栏与初始尺寸：GPUI 的 Linux 后端不处理 `WindowControlArea`，
//! 标题栏按钮和拖动通过显式事件处理完成。

use gpui::{
    App, Context, Div, MouseButton, Pixels, Size, Window, WindowControlArea, div, prelude::*, px,
    size, svg,
};

use crate::ui::{
    CLOSE_SVG, LOGO_SVG, MAXIMIZE_SVG, MINIMIZE_SVG, MOON_SVG, Palette, RESTORE_SVG, RootView,
    SUN_SVG,
};

pub(in crate::ui) fn initial_window_size(cx: &App) -> Size<Pixels> {
    // Wayland 分数缩放下 GPUI 按整数缩放上报逻辑尺寸
    // （如 1.5x 时 3840x2160 会报成 1920x1080），用 0.8 补偿为实际逻辑屏幕的约 60%。
    cx.primary_display()
        .or_else(|| cx.displays().into_iter().next())
        .map(|display| {
            let display_size = display.bounds().size;
            size(display_size.width * 0.8, display_size.height * 0.8)
        })
        .unwrap_or_else(|| size(px(1280.), px(800.)))
}

impl RootView {
    pub(in crate::ui) fn render_titlebar(
        &self,
        window: &Window,
        p: Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme_icon = if self.dark {
            svg().data(MOON_SVG).size(px(16.)).text_color(p.fg)
        } else {
            svg().data(SUN_SVG).size(px(16.)).text_color(p.fg)
        };
        let max_icon = if window.is_maximized() {
            RESTORE_SVG
        } else {
            MAXIMIZE_SVG
        };
        div()
            .h(px(40.))
            .flex_none()
            .flex()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .w(px(36.))
                    .h(px(40.))
                    .child(svg().data(LOGO_SVG).size(px(20.)).text_color(p.fg)),
            )
            .child(
                div()
                    .flex_1()
                    .h(px(40.))
                    .id("titlebar-drag")
                    .window_control_area(WindowControlArea::Drag)
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|_, _, window, _| {
                            window.start_window_move();
                        }),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .w(px(46.))
                    .h(px(40.))
                    .cursor_pointer()
                    .id("theme-toggle")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.dark = !this.dark;
                        cx.notify();
                    }))
                    .child(theme_icon),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .w(px(46.))
                    .h(px(40.))
                    .cursor_pointer()
                    .id("titlebar-min")
                    .window_control_area(WindowControlArea::Min)
                    .on_click(cx.listener(|_, _, window, _| {
                        window.minimize_window();
                    }))
                    .child(svg().data(MINIMIZE_SVG).size(px(16.)).text_color(p.fg)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .w(px(46.))
                    .h(px(40.))
                    .cursor_pointer()
                    .id("titlebar-max")
                    .window_control_area(WindowControlArea::Max)
                    .on_click(cx.listener(|_, _, window, _| {
                        window.zoom_window();
                    }))
                    .child(svg().data(max_icon).size(px(16.)).text_color(p.fg)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .w(px(46.))
                    .h(px(40.))
                    .cursor_pointer()
                    .id("titlebar-close")
                    .window_control_area(WindowControlArea::Close)
                    .on_click(cx.listener(|_, _, window, _| {
                        window.remove_window();
                    }))
                    .child(svg().data(CLOSE_SVG).size(px(16.)).text_color(p.fg)),
            )
    }
}
