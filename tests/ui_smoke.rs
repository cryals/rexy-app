use r3x_app_lib::{
    R3xAppState, R3xI18n, R3xPalette, build_window, init_services_with_secret_store,
    shutdown_services,
};
use r3x_storage::{AppPaths, MemorySecretStore};
use slint::{ComponentHandle, Global, Model};
use std::sync::Arc;
use tempfile::tempdir;

#[test]
fn full_expressive_ui_navigation_onboarding_import_and_persistence() {
    i_slint_backend_testing::init_no_event_loop();

    let dir = tempdir().expect("tempdir");
    let paths = AppPaths::from_root(dir.path());
    let (bootstrap, runtime) =
        init_services_with_secret_store(&paths, Arc::new(MemorySecretStore::new()))
            .expect("init services");
    let bootstrap = Arc::new(bootstrap);
    let ui = build_window(&bootstrap).expect("build main window");

    let state = R3xAppState::get(&ui);
    assert_eq!(state.get_app_version().as_str(), "v1.2.0");

    // Fresh state starts on onboarding gate
    assert!(state.get_show_onboarding());
    state.invoke_complete_onboarding();
    assert!(!state.get_show_onboarding());
    assert!(
        bootstrap
            .db
            .load_settings()
            .expect("settings")
            .onboarding_completed
    );

    // Traverse all 8 main navigation destinations
    for nav in 0..=7 {
        state.invoke_nav_selected(nav);
        assert_eq!(state.get_current_nav(), nav);
    }

    // Core Manager lists all 14 embedded manifests
    assert_eq!(state.get_cores().row_count(), 14);

    // Responsive desktop & mobile viewports, adaptive modals, and Home -> Connections navigation
    ui.window().set_size(slint::LogicalSize::new(390.0, 844.0));
    state.invoke_open_connections_clicked();
    assert_eq!(state.get_current_nav(), 4);
    state.invoke_open_modal("add_subscription".into());
    assert_eq!(state.get_active_modal().as_str(), "add_subscription");
    state.invoke_submit_add_subscription("Bad".into(), "".into());
    assert_eq!(state.get_active_modal().as_str(), "add_subscription");
    assert!(!state.get_form_sub_error().is_empty());
    state.invoke_close_modal();
    assert!(state.get_active_modal().is_empty());

    state.invoke_open_modal("import_uri".into());
    state.set_form_import_text("not-a-valid-uri".into());
    state.invoke_submit_import_uri("not-a-valid-uri".into());
    assert_eq!(state.get_active_modal().as_str(), "import_uri");
    assert_eq!(state.get_form_import_text().as_str(), "not-a-valid-uri");
    assert!(!state.get_form_import_error().is_empty());
    state.set_form_import_text("".into());
    state.invoke_close_modal();
    assert!(state.get_active_modal().is_empty());

    state.invoke_open_modal("install_core_local".into());
    assert_eq!(state.get_active_modal().as_str(), "install_core_local");
    state.invoke_close_modal();
    assert!(state.get_active_modal().is_empty());

    ui.window().set_size(slint::LogicalSize::new(1280.0, 800.0));

    // Key-based i18n works across all built-in locales (starting cleanly from explicit English)
    let i18n_ui = R3xI18n::get(&ui);
    state.invoke_language_selected("en".into());
    assert_eq!(state.get_language_code().as_str(), "en");
    assert_eq!(i18n_ui.get_locale().as_str(), "en");
    let rev_en = i18n_ui.get_rev();
    assert_eq!(
        i18n_ui.invoke_lookup(rev_en, "nav.home".into()).as_str(),
        "Home"
    );

    // Encrypted backup works cleanly in English first
    state.invoke_submit_backup_export("correcthorsebatterystaple".into());
    assert!(
        state
            .get_backup_status_text()
            .contains("Exported encrypted backup")
    );

    // Theme switching (Light -> AMOLED) and key-based locale switches persist to SQLite
    state.invoke_theme_selected(1);
    assert!(!R3xPalette::get(&ui).get_is_dark());
    state.invoke_theme_selected(3);
    assert!(R3xPalette::get(&ui).get_is_dark());
    assert!(R3xPalette::get(&ui).get_is_amoled());

    for (code, expected_home) in [
        ("uk", "Головна"),
        ("be", "Галоўная"),
        ("kk", "Басты бет"),
        ("ru", "Главная"),
    ] {
        let prev_rev = i18n_ui.get_rev();
        state.invoke_language_selected(code.into());
        assert_eq!(state.get_language_code().as_str(), code);
        assert_eq!(i18n_ui.get_locale().as_str(), code);
        assert_ne!(i18n_ui.get_rev(), prev_rev);
        let cur_rev = i18n_ui.get_rev();
        assert_eq!(
            i18n_ui.invoke_lookup(cur_rev, "nav.home".into()).as_str(),
            expected_home
        );
    }

    // System mode retains "system" preference and resolves to a supported active locale
    state.invoke_language_selected("system".into());
    assert_eq!(state.get_language_code().as_str(), "system");
    assert!(!i18n_ui.get_locale().is_empty());

    // Switch back to Russian and verify translated backup status & persisted SQLite setting
    state.invoke_language_selected("ru".into());
    assert_eq!(
        bootstrap.db.load_settings().expect("settings").language,
        r3x_domain::Language::Ru
    );
    state.invoke_reduced_motion_toggled(true);
    assert!(state.get_reduced_motion());

    // Russian backup export emits localized status
    state.invoke_submit_backup_export("correcthorsebatterystaple".into());
    assert!(
        state
            .get_backup_status_text()
            .contains("Экспортирована зашифрованная копия")
    );

    // Live VLESS URI import with flag emoji infers PL country code -> SQLite -> clean display name (no tofu/pipe prefix)
    let vless = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=reality&sni=cdn.example.invalid&pbk=PubKey123&sid=ab12#%F0%9F%87%B5%F0%9F%87%B1%20%7C%20%D0%92%D0%B0%D1%80%D1%88%D0%B0%D0%B2%D0%B0";
    state.invoke_submit_import_uri(vless.into());
    assert_eq!(state.get_profile_count(), 1);
    assert!(state.get_has_selected_server());
    assert_eq!(state.get_server_flag_code().as_str(), "pl");
    let first_row = state.get_profiles().row_data(0).expect("first profile row");
    assert_eq!(first_row.country_code.as_str(), "PL");
    assert_eq!(first_row.name.as_str(), "Варшава");
    assert_eq!(bootstrap.db.list_profiles().expect("db profiles").len(), 1);

    state.invoke_connections_search_changed("xray".into());
    assert_eq!(state.get_connections_search().as_str(), "xray");
    state.invoke_connections_search_changed("".into());

    // Add LAN routing presets and generate Raw Config preview (purely in-memory)
    state.invoke_add_preset_rules();
    assert!(state.get_routing_rule_count() >= 3);
    state.invoke_refresh_raw_config(0);
    assert!(state.get_raw_config_preview().contains("vless"));
    assert!(
        !paths.cache_dir.join("preview").exists(),
        "raw config preview must not write secret config files to disk"
    );

    // Dynamic protocol filter works cleanly
    assert_eq!(state.get_available_protocols().row_count(), 1);
    state.invoke_set_protocol_filter("Trojan".into());
    assert_eq!(state.get_profiles().row_count(), 0);
    state.invoke_set_protocol_filter("".into());
    assert_eq!(state.get_profiles().row_count(), 1);

    // Verify redacted logs populated
    state.set_diagnostics_tab(4);
    state.invoke_refresh_logs();
    assert!(state.get_log_entry_count() > 0);

    // Verify selected_core detail binding, startup core choice, safe-area insets, and snackbar dismiss
    assert_eq!(state.get_selected_core().id.as_str(), "xray");
    state.invoke_select_core("sing-box".into());
    assert_eq!(state.get_selected_core().id.as_str(), "sing-box");

    state.invoke_apply_startup_core_choice(1);
    assert_eq!(state.get_startup_core_choice(), 1);
    assert_eq!(
        bootstrap
            .db
            .load_settings()
            .expect("settings")
            .global_core_preference,
        r3x_domain::CorePreference::Preferred(r3x_domain::CoreId::Xray)
    );
    state.invoke_apply_startup_core_choice(0);
    assert_eq!(state.get_startup_core_choice(), 0);
    assert_eq!(
        bootstrap
            .db
            .load_settings()
            .expect("settings")
            .global_core_preference,
        r3x_domain::CorePreference::Auto
    );

    state.set_safe_area_top(28.0);
    state.set_safe_area_bottom(12.0);
    assert_eq!(state.get_safe_area_top(), 28.0);
    assert_eq!(state.get_safe_area_bottom(), 12.0);

    state.set_snackbar_message("Test notice".into());
    state.invoke_dismiss_snackbar();
    assert!(state.get_snackbar_message().is_empty());

    drop(ui);
    shutdown_services(&bootstrap, runtime);
}
