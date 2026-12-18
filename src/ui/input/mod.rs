//! 通用文本输入控件：状态、元素绘制与输入事件处理。

use std::ops::Range;

use gpui::{
    App, Bounds, ClipboardItem, ContentMask, Context, Element, ElementId, ElementInputHandler,
    Entity, FocusHandle, GlobalElementId, Hsla, LayoutId, PaintQuad, Pixels, Point, Rgba,
    SharedString, Style, TextRun, TextStyle, Window, WrappedLine, actions, fill, point, px,
    relative, size,
};

use super::RootView;
use super::input_target::InputTarget;

mod handler;

use handler::{next_boundary, previous_boundary, range_from_utf16};

actions!(
    aes,
    [
        Backspace, Delete, Left, Right, Home, End, Enter, SelectAll, Copy, Cut, Paste
    ]
);

pub(super) const SCROLLBAR_WIDTH: Pixels = px(10.);
const SCROLLBAR_THUMB_MIN: f32 = 24.;

pub(super) struct InputState {
    pub(super) focus: FocusHandle,
    pub(super) content: String,
    pub(super) cursor: usize,
    pub(super) selection: Range<usize>,
    pub(super) selection_anchor: Option<usize>,
    pub(super) is_selecting: bool,
    pub(super) read_only: bool,
    scroll_y: Pixels,
    scroll_dragging: bool,
    layout_bounds: Option<Bounds<Pixels>>,
    layout_lines: Vec<(usize, WrappedLine)>,
    layout_text_offset_y: Pixels,
    layout_line_height: Pixels,
    layout_content_height: Pixels,
}

impl InputState {
    pub(super) fn new(cx: &mut Context<RootView>) -> Self {
        Self {
            focus: cx.focus_handle(),
            content: String::new(),
            cursor: 0,
            selection: 0..0,
            selection_anchor: None,
            is_selecting: false,
            read_only: false,
            scroll_y: Pixels::ZERO,
            scroll_dragging: false,
            layout_bounds: None,
            layout_lines: Vec::new(),
            layout_text_offset_y: Pixels::ZERO,
            layout_line_height: px(20.),
            layout_content_height: Pixels::ZERO,
        }
    }

    fn max_scroll(&self) -> Pixels {
        let viewport = self
            .layout_bounds
            .map(|bounds| bounds.size.height)
            .unwrap_or(Pixels::ZERO);
        (self.layout_content_height - viewport).max(Pixels::ZERO)
    }

    pub(super) fn reset_scroll(&mut self) {
        self.scroll_y = Pixels::ZERO;
    }

    pub(super) fn scroll_by(&mut self, delta_y: Pixels) -> bool {
        let max = self.max_scroll();
        let next = (self.scroll_y + delta_y).clamp(Pixels::ZERO, max);
        if next != self.scroll_y {
            self.scroll_y = next;
            true
        } else {
            false
        }
    }

    pub(super) fn scrollbar_hit(&self, position: Point<Pixels>) -> bool {
        let Some(bounds) = self.layout_bounds else {
            return false;
        };
        self.max_scroll() > Pixels::ZERO
            && position.x >= bounds.right() - SCROLLBAR_WIDTH
            && position.x <= bounds.right()
            && position.y >= bounds.top()
            && position.y <= bounds.bottom()
    }

    pub(super) fn start_scroll_drag(&mut self, position: Point<Pixels>) {
        self.scroll_dragging = true;
        self.scroll_to_position(position);
    }

    pub(super) fn drag_scroll(&mut self, position: Point<Pixels>) -> bool {
        if !self.scroll_dragging {
            return false;
        }
        self.scroll_to_position(position);
        true
    }

    pub(super) fn end_scroll_drag(&mut self) -> bool {
        let was_dragging = self.scroll_dragging;
        self.scroll_dragging = false;
        was_dragging
    }

    fn scroll_to_position(&mut self, position: Point<Pixels>) {
        let Some(bounds) = self.layout_bounds else {
            return;
        };
        let max = self.max_scroll();
        if max <= Pixels::ZERO {
            self.scroll_y = Pixels::ZERO;
            return;
        }
        let viewport = bounds.size.height.as_f32();
        let content = self.layout_content_height.as_f32();
        let thumb_height = (viewport * viewport / content).max(SCROLLBAR_THUMB_MIN);
        let track = (viewport - thumb_height).max(0.);
        if track <= 0.5 {
            self.scroll_y = Pixels::ZERO;
            return;
        }
        let local_y = (position.y - bounds.top()).as_f32().clamp(0., viewport);
        let fraction = ((local_y - thumb_height * 0.5) / track).clamp(0., 1.);
        self.scroll_y = px(max.as_f32() * fraction);
    }

    pub(super) fn clear_selection(&mut self) {
        self.selection = self.cursor..self.cursor;
        self.selection_anchor = None;
    }

    pub(super) fn index_for_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let Some(bounds) = self.layout_bounds else {
            return self.cursor;
        };
        if position.y < bounds.top() {
            return 0;
        }
        if position.y > bounds.bottom() {
            return self.content.len();
        }
        if self.layout_lines.is_empty() {
            return self.cursor;
        }
        let rel_y = ((position.y - bounds.top()) - self.layout_text_offset_y).max(Pixels::ZERO);
        let x = position.x - bounds.left();
        let line_height = self.layout_line_height;
        let mut line_top = Pixels::ZERO;
        for (line_start, line) in &self.layout_lines {
            let line_bottom = line_top + line.size(line_height).height;
            if rel_y < line_bottom {
                let local = point(x, rel_y - line_top);
                let index_in_line = line
                    .closest_index_for_position(local, line_height)
                    .unwrap_or_else(|index| index);
                return (line_start + index_in_line).min(self.content.len());
            }
            line_top = line_bottom;
        }
        self.content.len()
    }

    pub(super) fn begin_selection(
        &mut self,
        position: Point<Pixels>,
        select_all: bool,
        window: &Window,
        cx: &mut Context<RootView>,
    ) {
        if select_all {
            self.cursor = self.content.len();
            self.selection = 0..self.content.len();
            self.selection_anchor = Some(0);
            self.is_selecting = false;
        } else {
            let index = self.index_for_position(position);
            self.cursor = index;
            self.selection = index..index;
            self.selection_anchor = Some(index);
            self.is_selecting = true;
        }
        window.notify_text_selection_changed(&self.focus);
        cx.notify();
    }

    pub(super) fn drag_selection(
        &mut self,
        position: Point<Pixels>,
        window: &Window,
        cx: &mut Context<RootView>,
    ) {
        if !self.is_selecting {
            return;
        }
        let index = self.index_for_position(position);
        let anchor = self.selection_anchor.unwrap_or(self.cursor);
        self.selection = if index < anchor {
            index..anchor
        } else {
            anchor..index
        };
        self.cursor = index;
        window.notify_text_selection_changed(&self.focus);
        cx.notify();
    }

    pub(super) fn end_selection(&mut self, cx: &mut Context<RootView>) {
        if self.is_selecting {
            self.is_selecting = false;
            cx.notify();
        }
    }

    pub(super) fn backspace(&mut self, window: &Window, cx: &mut Context<RootView>) {
        if self.read_only {
            return;
        }
        if !self.selection.is_empty() {
            let range = self.selection.clone();
            self.content.replace_range(range.clone(), "");
            self.cursor = range.start;
            self.clear_selection();
            window.notify_text_input_changed(&self.focus);
        } else if self.cursor > 0 {
            let previous = previous_boundary(&self.content, self.cursor);
            self.content.replace_range(previous..self.cursor, "");
            self.cursor = previous;
            self.clear_selection();
            window.notify_text_input_changed(&self.focus);
        }
        cx.notify();
    }

    pub(super) fn delete(&mut self, window: &Window, cx: &mut Context<RootView>) {
        if self.read_only {
            return;
        }
        if !self.selection.is_empty() {
            let range = self.selection.clone();
            self.content.replace_range(range.clone(), "");
            self.cursor = range.start;
            self.clear_selection();
            window.notify_text_input_changed(&self.focus);
        } else if self.cursor < self.content.len() {
            let next = next_boundary(&self.content, self.cursor);
            let cursor = self.cursor;
            self.content.replace_range(cursor..next, "");
            self.clear_selection();
            window.notify_text_input_changed(&self.focus);
        }
        cx.notify();
    }

    pub(super) fn left(&mut self, cx: &mut Context<RootView>) {
        if !self.selection.is_empty() {
            self.cursor = self.selection.start;
        } else if self.cursor > 0 {
            self.cursor = previous_boundary(&self.content, self.cursor);
        }
        self.clear_selection();
        cx.notify();
    }

    pub(super) fn right(&mut self, cx: &mut Context<RootView>) {
        if !self.selection.is_empty() {
            self.cursor = self.selection.end;
        } else if self.cursor < self.content.len() {
            self.cursor = next_boundary(&self.content, self.cursor);
        }
        self.clear_selection();
        cx.notify();
    }

    pub(super) fn home(&mut self, cx: &mut Context<RootView>) {
        self.cursor = 0;
        self.clear_selection();
        cx.notify();
    }

    pub(super) fn end(&mut self, cx: &mut Context<RootView>) {
        self.cursor = self.content.len();
        self.clear_selection();
        cx.notify();
    }

    pub(super) fn enter(&mut self, window: &Window, cx: &mut Context<RootView>) {
        if self.read_only {
            return;
        }
        let range = if self.selection.is_empty() {
            self.cursor..self.cursor
        } else {
            self.selection.clone()
        };
        self.content.replace_range(range.clone(), "\n");
        self.cursor = range.start + 1;
        self.clear_selection();
        window.notify_text_input_changed(&self.focus);
        cx.notify();
    }

    pub(super) fn replace_text(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &Window,
        cx: &mut Context<RootView>,
    ) {
        if self.read_only {
            return;
        }
        let range = match range_utf16 {
            Some(range_utf16) => range_from_utf16(&self.content, &range_utf16),
            None if !self.selection.is_empty() => self.selection.clone(),
            None => self.cursor..self.cursor,
        };
        self.content.replace_range(range.clone(), new_text);
        self.cursor = range.start + new_text.len();
        self.clear_selection();
        window.notify_text_input_changed(&self.focus);
        cx.notify();
    }

    pub(super) fn copy(&self, cx: &mut Context<RootView>) {
        if !self.selection.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selection.clone()].to_string(),
            ));
        }
    }

    pub(super) fn cut(&mut self, window: &Window, cx: &mut Context<RootView>) {
        if self.read_only || self.selection.is_empty() {
            return;
        }
        cx.write_to_clipboard(ClipboardItem::new_string(
            self.content[self.selection.clone()].to_string(),
        ));
        self.replace_text(None, "", window, cx);
    }

    pub(super) fn paste(&mut self, multiline: bool, window: &Window, cx: &mut Context<RootView>) {
        if self.read_only {
            return;
        }
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            return;
        };
        let text = if multiline {
            text
        } else {
            text.replace("\r\n", " ").replace(['\r', '\n'], " ")
        };
        self.replace_text(None, &text, window, cx);
    }

    pub(super) fn select_all(&mut self, window: &Window, cx: &mut Context<RootView>) {
        self.cursor = self.content.len();
        self.selection = 0..self.content.len();
        self.selection_anchor = Some(0);
        self.is_selecting = false;
        window.notify_text_selection_changed(&self.focus);
        cx.notify();
    }
}

pub(super) struct InputPrepaint {
    lines: Vec<WrappedLine>,
    line_starts: Vec<usize>,
    selection: Vec<PaintQuad>,
    cursor: Option<PaintQuad>,
    content_top: Pixels,
    content_height: Pixels,
    scroll_y: Pixels,
}

pub(super) struct InputText {
    pub(super) view: Entity<RootView>,
    pub(super) target: InputTarget,
    pub(super) selection_color: Rgba,
    pub(super) scrollbar_track: Rgba,
    pub(super) scrollbar_thumb: Rgba,
}

impl Element for InputText {
    type RequestLayoutState = ();
    type PrepaintState = InputPrepaint;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = relative(1.).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let view = self.view.read(cx);
        let state = view.input_state(self.target);
        let content = state.content.clone();
        let cursor_offset = state.cursor;
        let selection = state.selection.clone();
        let is_focused = state.focus.is_focused(window);

        let style = window.text_style();
        let text_color = style.color;
        let font_size = style.font_size.to_pixels(window.rem_size());
        let line_height = window.line_height();
        let multiline = self.target.multiline();
        let wrap_width = if multiline {
            Some((bounds.size.width - SCROLLBAR_WIDTH).max(px(1.)))
        } else {
            None
        };
        let (lines, line_starts) = shape_input_lines(
            self.target,
            &content,
            &style,
            text_color,
            font_size,
            wrap_width,
            window,
        );
        let content_height: Pixels = lines.iter().map(|line| line.size(line_height).height).sum();
        let max_scroll = (content_height - bounds.size.height).max(Pixels::ZERO);
        let scroll_y = if multiline {
            state.scroll_y.clamp(Pixels::ZERO, max_scroll)
        } else {
            Pixels::ZERO
        };

        let content_top = if multiline {
            bounds.top() - scroll_y
        } else {
            bounds.top() + (bounds.size.height - line_height) * 0.5
        };
        let selection_quads = build_selection_quads(
            &lines,
            &line_starts,
            &selection,
            bounds,
            content_top,
            line_height,
            self.selection_color,
        );
        let cursor = if is_focused && selection.is_empty() {
            build_cursor_quad(
                &lines,
                &content,
                cursor_offset,
                bounds,
                content_top,
                line_height,
                text_color,
            )
        } else {
            None
        };

        InputPrepaint {
            lines,
            line_starts,
            selection: selection_quads,
            cursor,
            content_top,
            content_height,
            scroll_y,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus = self.view.read(cx).input_state(self.target).focus.clone();
        window.handle_input(
            &focus,
            ElementInputHandler::new(bounds, self.view.clone()),
            cx,
        );

        let line_height = window.line_height();
        let multiline = self.target.multiline();
        let content_bounds = if multiline {
            Bounds::new(
                bounds.origin,
                size(
                    (bounds.size.width - SCROLLBAR_WIDTH).max(px(1.)),
                    bounds.size.height,
                ),
            )
        } else {
            bounds
        };
        window.with_content_mask(
            Some(ContentMask {
                bounds: content_bounds,
            }),
            |window| {
                for quad in prepaint.selection.drain(..) {
                    window.paint_quad(quad);
                }
                let mut line_top = Pixels::ZERO;
                for line in prepaint.lines.iter() {
                    let origin = point(bounds.left(), prepaint.content_top + line_top);
                    line.paint(origin, line_height, gpui::TextAlign::Left, None, window, cx)
                        .ok();
                    line_top += line.size(line_height).height;
                }

                if let Some(cursor) = prepaint.cursor.take() {
                    window.paint_quad(cursor);
                }
            },
        );

        if multiline {
            let viewport_height = bounds.size.height.as_f32();
            let content_height = prepaint.content_height.as_f32();
            if content_height > viewport_height + 0.5 {
                let track_x = bounds.right() - px(8.);
                let track_bounds = Bounds::new(
                    point(track_x, bounds.top()),
                    size(px(6.), bounds.size.height),
                );
                window.paint_quad(fill(track_bounds, self.scrollbar_track));
                let max_scroll = (content_height - viewport_height).max(1.);
                let thumb_height = (viewport_height * viewport_height / content_height)
                    .max(SCROLLBAR_THUMB_MIN)
                    .min(viewport_height);
                let track_height = (viewport_height - thumb_height).max(0.);
                let thumb_top =
                    bounds.top() + px(track_height * (prepaint.scroll_y.as_f32() / max_scroll));
                let thumb_bounds =
                    Bounds::new(point(track_x, thumb_top), size(px(6.), px(thumb_height)));
                window.paint_quad(fill(thumb_bounds, self.scrollbar_thumb));
            }
        }

        let lines = std::mem::take(&mut prepaint.lines);
        let line_starts = std::mem::take(&mut prepaint.line_starts);
        let content_top = prepaint.content_top;
        let content_height = prepaint.content_height;
        let scroll_y = prepaint.scroll_y;
        self.view.update(cx, |view, _cx| {
            let state = view.input_state_mut(self.target);
            state.layout_bounds = Some(bounds);
            state.layout_lines = line_starts.into_iter().zip(lines).collect();
            state.layout_text_offset_y = content_top - bounds.top();
            state.layout_line_height = line_height;
            state.layout_content_height = content_height;
            state.scroll_y = scroll_y;
        });
    }
}

fn shape_input_lines(
    target: InputTarget,
    content: &str,
    style: &TextStyle,
    text_color: Hsla,
    font_size: Pixels,
    wrap_width: Option<Pixels>,
    window: &mut Window,
) -> (Vec<WrappedLine>, Vec<usize>) {
    let mut line_starts = Vec::new();
    if content.is_empty() {
        line_starts.push(0);
        let placeholder: SharedString = target.placeholder().into();
        let run = TextRun {
            len: placeholder.len(),
            font: style.font(),
            color: text_color.opacity(0.45),
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let lines = window
            .text_system()
            .shape_text(placeholder, font_size, &[run], None, None)
            .map(|lines| lines.into_iter().collect())
            .unwrap_or_default();
        return (lines, line_starts);
    }

    let mut offset = 0;
    for line in content.split('\n') {
        line_starts.push(offset);
        offset += line.len() + 1;
    }
    let text: SharedString = SharedString::from(content.to_string());
    let run = TextRun {
        len: text.len(),
        font: style.font(),
        color: text_color,
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    let lines = window
        .text_system()
        .shape_text(text, font_size, &[run], wrap_width, None)
        .map(|lines| lines.into_iter().collect())
        .unwrap_or_default();
    (lines, line_starts)
}

fn build_selection_quads(
    lines: &[WrappedLine],
    line_starts: &[usize],
    selection: &Range<usize>,
    bounds: Bounds<Pixels>,
    content_top: Pixels,
    line_height: Pixels,
    color: Rgba,
) -> Vec<PaintQuad> {
    let mut quads = Vec::new();
    if selection.is_empty() {
        return quads;
    }
    let mut visual_top = Pixels::ZERO;
    for (line_index, line) in lines.iter().enumerate() {
        let line_start = line_starts.get(line_index).copied().unwrap_or(0);
        for (v_start, v_end) in wrap_line_ranges(line) {
            let global_start = line_start + v_start;
            let global_end = line_start + v_end;
            let from = selection.start.max(global_start);
            let to = selection.end.min(global_end);
            if to > from {
                let x1 = if v_start > 0 && from == global_start {
                    Pixels::ZERO
                } else {
                    line.position_for_index(from - line_start, line_height)
                        .map(|p| p.x)
                        .unwrap_or(Pixels::ZERO)
                };
                let x2 = line
                    .position_for_index(to - line_start, line_height)
                    .map(|p| p.x)
                    .unwrap_or(x1);
                let width = x2 - x1;
                quads.push(fill(
                    Bounds::new(
                        point(bounds.left() + x1, content_top + visual_top),
                        size(if width > px(1.) { width } else { px(1.) }, line_height),
                    ),
                    color,
                ));
            }
            visual_top += line_height;
        }
    }
    quads
}

fn build_cursor_quad(
    lines: &[WrappedLine],
    content: &str,
    cursor_offset: usize,
    bounds: Bounds<Pixels>,
    content_top: Pixels,
    line_height: Pixels,
    color: Hsla,
) -> Option<PaintQuad> {
    let (line_index, offset_in_line) = if content.is_empty() {
        (0, 0)
    } else {
        cursor_line_and_offset(content, cursor_offset)
    };
    let line_index = line_index.min(lines.len().saturating_sub(1));
    let mut visual_top = Pixels::ZERO;
    for line in &lines[..line_index] {
        visual_top += line.size(line_height).height;
    }
    let line = lines.get(line_index)?;
    let pos = line
        .position_for_index(offset_in_line, line_height)
        .unwrap_or(point(Pixels::ZERO, Pixels::ZERO));
    Some(fill(
        Bounds::new(
            point(bounds.left() + pos.x, content_top + visual_top + pos.y),
            size(px(1.5), line_height),
        ),
        color,
    ))
}

fn wrap_line_ranges(line: &WrappedLine) -> Vec<(usize, usize)> {
    let runs = line.runs();
    let len = line.len();
    let mut ranges = Vec::new();
    let mut start = 0;
    for boundary in line.wrap_boundaries() {
        let end = runs
            .get(boundary.run_ix)
            .and_then(|run| run.glyphs.get(boundary.glyph_ix))
            .map(|glyph| glyph.index)
            .unwrap_or(len);
        ranges.push((start, end));
        start = end;
    }
    ranges.push((start, len));
    ranges
}

fn cursor_line_and_offset(content: &str, cursor: usize) -> (usize, usize) {
    let mut line_index = 0;
    let mut line_start = 0;
    for (index, ch) in content.char_indices() {
        if index >= cursor {
            break;
        }
        if ch == '\n' {
            line_index += 1;
            line_start = index + 1;
        }
    }
    (line_index, cursor - line_start)
}
