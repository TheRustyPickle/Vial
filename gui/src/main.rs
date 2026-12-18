mod config;
mod crypto;
mod recv;
mod send;
mod utils;

use gpui_kit::assets::Assets;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::{Theme, h_flex, v_flex};
use gpui_kit::{
    AppContext, Context, Entity, IntoElement, ParentElement, Render, Size, Styled, TaskExt, Window,
    WindowOptions,
};
use vial_shared::config::Config;

use crate::config::{ConfigEvent, ConfigView};
use crate::recv::ReceiveView;
use crate::send::SendView;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum MainTab {
    #[default]
    Send = 0,
    Receive = 1,
    Config = 2,
}

impl MainTab {
    fn from_index(index: usize) -> Self {
        match index {
            0 => Self::Send,
            1 => Self::Receive,
            2 => Self::Config,
            _ => panic!("This should never happen"),
        }
    }
}

struct MainWindow {
    active_tab: MainTab,
    send_view: Entity<SendView>,
    recv_view: Entity<ReceiveView>,
    config_view: Entity<ConfigView>,
}

impl MainWindow {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let config = Config::get_config();
        let send_entity = cx.new(|cx| SendView::new(config.clone(), window, cx));
        let recv_entity = cx.new(|cx| ReceiveView::new(config.clone(), window, cx));
        let config_entity = cx.new(|cx| ConfigView::new(config, window, cx));

        let send_clone = send_entity.clone();
        let recv_clone = recv_entity.clone();

        cx.subscribe(&config_entity, move |_, _, event, cx| match event {
            ConfigEvent::Reloaded => {
                let config = Config::get_config();
                send_clone.update(cx, |view, cx| {
                    view.update_config(cx, &config);
                });

                recv_clone.update(cx, |view, _| {
                    view.update_config(&config);
                });
            }
        })
        .detach();

        Self {
            active_tab: MainTab::default(),
            send_view: send_entity,
            recv_view: recv_entity,
            config_view: config_entity,
        }
    }

    fn set_active_tab(&mut self, index: usize, _window: &mut Window, cx: &mut Context<Self>) {
        self.active_tab = MainTab::from_index(index);
        cx.notify();
    }

    fn render_tab(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        match self.active_tab {
            MainTab::Send => v_flex().size_full().child(self.send_view.clone()),
            MainTab::Receive => v_flex().size_full().child(self.recv_view.clone()),
            MainTab::Config => v_flex().size_full().child(self.config_view.clone()),
        }
    }
}

impl Render for MainWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let active_tab_index = self.active_tab as usize;

        v_flex()
            .size_full()
            .items_center()
            .gap_2()
            .child(
                h_flex()
                    .pt_2()
                    .items_center()
                    .justify_center()
                    .w_3_5()
                    .child(
                        TabBar::new("tabs")
                            .w_full()
                            .segmented()
                            .selected_index(active_tab_index)
                            .on_click(cx.listener(|this, ix: &usize, window, cx| {
                                this.set_active_tab(*ix, window, cx);
                            }))
                            .items_center()
                            .justify_center()
                            .child(Tab::new().label("Send").flex_1())
                            .child(Tab::new().label("Receive").flex_1())
                            .child(Tab::new().label("Config").flex_1()),
                    ),
            )
            .child(v_flex().h_full().w_4_5().child(self.render_tab(window, cx)))
    }
}

fn main() {
    gpui_kit::application().with_assets(Assets).run(|cx| {
        gpui_kit::init(cx);

        gpui_kit::open_window(WindowOptions::default(), cx, |window, cx| {
            window.activate_window();
            window.set_window_title("Vial");

            window.resize(Size::new(850.0.into(), 800.0.into()));

            Theme::sync_system_appearance(Some(window), cx);

            cx.new(|cx| MainWindow::new(window, cx))
        })
        .detach_and_log_err(cx);
    });
}
