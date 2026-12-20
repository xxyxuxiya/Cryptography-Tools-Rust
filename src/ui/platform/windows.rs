//! Windows 窗口标题栏与初始尺寸：标题栏窗口控制区域交给系统原生处理。

use gpui::{
    App, Context, Div, Pixels, Size, Window, WindowControlArea, div, prelude::*, px, size, svg,
};

use crate::ui::{
    CLOSE_SVG, LOGO_SVG, MAXIMIZE_SVG, MINIMIZE_SVG, MOON_SVG, Palette, RESTORE_SVG, RootView,
    SUN_SVG,
};

pub(in crate::ui) fn initial_window_size(cx: &App) -> Size<Pixels> {
    cx.primary_display()
        .map(|display| {
            let display_size = display.bounds().size;
            size(display_size.width * 0.6, display_size.height * 0.6)
        })
        .unwrap_or_else(|| size(px(760.), px(240.)))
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
                    .window_control_area(WindowControlArea::Drag),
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
                    .window_control_area(WindowControlArea::Min)
                    .child(svg().data(MINIMIZE_SVG).size(px(16.)).text_color(p.fg)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .w(px(46.))
                    .h(px(40.))
                    .window_control_area(WindowControlArea::Max)
                    .child(svg().data(max_icon).size(px(16.)).text_color(p.fg)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .w(px(46.))
                    .h(px(40.))
                    .window_control_area(WindowControlArea::Close)
                    .child(svg().data(CLOSE_SVG).size(px(16.)).text_color(p.fg)),
            )
    }
}
