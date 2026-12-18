//! 通用输入框视图渲染与键盘动作绑定。

use gpui::{
    Context, CursorStyle, Div, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent,
    ParentElement, Pixels, ScrollEvent, Stateful, Styled, Window, div, prelude::*, px, rgb,
};

use super::Palette;
use super::RootView;
use super::input::{
    Backspace, Copy, Cut, Delete, End, Enter, Home, InputText, Left, Paste, Right, SelectAll,
};
use super::input_target::InputTarget;

pub(super) const ERROR_COLOR: u32 = 0xe5484d;
pub(super) const CONTROL_HEIGHT: Pixels = px(36.);

impl RootView {
    pub(in crate::ui) fn render_primary_button(
        &self,
        id: &'static str,
        label: &'static str,
        palette: Palette,
        cx: &mut Context<Self>,
        on_click: impl Fn(&mut RootView, &mut Context<RootView>) + 'static,
    ) -> Stateful<Div> {
        div()
            .id(id)
            .w(px(140.))
            .h(CONTROL_HEIGHT)
            .flex()
            .items_center()
            .justify_center()
            .rounded_md()
            .bg(palette.accent)
            .text_color(rgb(0xffffff))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| on_click(this, cx)))
            .child(label)
    }
    pub(in crate::ui) fn render_input(
        &self,
        target: InputTarget,
        disabled: bool,
        invalid: bool,
        window: &Window,
        palette: Palette,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let view = cx.entity();
        let focus = self.input_state(target).focus.clone();
        let is_focused = focus.is_focused(window);
        let border = if invalid {
            rgb(ERROR_COLOR)
        } else if is_focused {
            palette.accent
        } else {
            palette.border
        };

        let container = div()
            .w_full()
            .flex()
            .flex_col()
            .rounded_md()
            .border_1()
            .border_color(border)
            .bg(palette.input_bg)
            .line_height(px(20.))
            .text_size(px(14.))
            .text_color(if disabled { palette.muted } else { palette.fg })
            .overflow_hidden()
            .when(disabled, |this| this.opacity(0.55))
            .when(target.multiline(), |this| {
                this.flex_1().min_h(px(0.)).p(px(8.))
            })
            .when(!target.multiline(), |this| this.h(CONTROL_HEIGHT).px_3())
            .id((target.id(), 0usize))
            .child(InputText {
                view,
                target,
                selection_color: palette.accent.opacity(0.35),
                scrollbar_track: palette.border,
                scrollbar_thumb: palette.muted.opacity(0.6),
            });

        if disabled {
            return container;
        }

        let container = self.bind_pointer_events(container, target, cx);
        self.bind_input_actions(container, target, cx)
    }

    fn bind_pointer_events(
        &self,
        container: Stateful<Div>,
        target: InputTarget,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let focus = self.input_state(target).focus.clone();
        let container = container
            .track_focus(&focus)
            .cursor(CursorStyle::IBeam)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                    if target.multiline() {
                        let state = this.input_state_mut(target);
                        if state.scrollbar_hit(event.position) {
                            state.start_scroll_drag(event.position);
                            cx.notify();
                            return;
                        }
                    }
                    let focus = this.input_state(target).focus.clone();
                    window.focus(&focus, cx);
                    this.input_state_mut(target).begin_selection(
                        event.position,
                        event.click_count >= 2,
                        window,
                        cx,
                    );
                }),
            )
            .on_mouse_move(
                cx.listener(move |this, event: &MouseMoveEvent, window, cx| {
                    if target.multiline()
                        && this.input_state_mut(target).drag_scroll(event.position)
                    {
                        cx.notify();
                        return;
                    }
                    this.input_state_mut(target)
                        .drag_selection(event.position, window, cx);
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(move |this, _: &MouseUpEvent, _window, cx| {
                    let state = this.input_state_mut(target);
                    state.end_selection(cx);
                    if state.end_scroll_drag() {
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(move |this, _: &MouseUpEvent, _window, cx| {
                    let state = this.input_state_mut(target);
                    state.end_selection(cx);
                    if state.end_scroll_drag() {
                        cx.notify();
                    }
                }),
            );
        if target.multiline() {
            container.on_scroll(cx.listener(move |this, event: &ScrollEvent, _window, cx| {
                let delta = event.delta.pixel_delta(px(20.)).y;
                if delta != Pixels::ZERO && this.input_state_mut(target).scroll_by(-delta) {
                    cx.notify();
                }
            }))
        } else {
            container
        }
    }

    fn bind_input_actions(
        &self,
        container: Stateful<Div>,
        target: InputTarget,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let container =
            container
                .on_action(cx.listener(move |this, _: &Backspace, window, cx| {
                    this.input_state_mut(target).backspace(window, cx)
                }))
                .on_action(cx.listener(move |this, _: &Delete, window, cx| {
                    this.input_state_mut(target).delete(window, cx)
                }))
                .on_action(cx.listener(move |this, _: &Left, _window, cx| {
                    this.input_state_mut(target).left(cx)
                }))
                .on_action(cx.listener(move |this, _: &Right, _window, cx| {
                    this.input_state_mut(target).right(cx)
                }))
                .on_action(cx.listener(move |this, _: &Home, _window, cx| {
                    this.input_state_mut(target).home(cx)
                }))
                .on_action(cx.listener(move |this, _: &End, _window, cx| {
                    this.input_state_mut(target).end(cx)
                }))
                .on_action(cx.listener(move |this, _: &SelectAll, window, cx| {
                    this.input_state_mut(target).select_all(window, cx)
                }))
                .on_action(
                    cx.listener(move |this, _: &Copy, _window, cx| {
                        this.input_state(target).copy(cx)
                    }),
                )
                .on_action(cx.listener(move |this, _: &Cut, window, cx| {
                    this.input_state_mut(target).cut(window, cx)
                }))
                .on_action(cx.listener(move |this, _: &Paste, window, cx| {
                    this.input_state_mut(target)
                        .paste(target.multiline(), window, cx)
                }));
        if target.multiline() {
            container.on_action(cx.listener(move |this, _: &Enter, window, cx| {
                this.input_state_mut(target).enter(window, cx)
            }))
        } else {
            container
        }
    }
}
