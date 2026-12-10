#[cfg(test)]
mod tests {
    #[test]
    fn selected_kotlin_default_bridge_emits_its_default_import_tier() {
        let source = super::super::super::engine::PreloadedFragmentSource::new([], []);
        brokk_bifrost_resolution_api::resolution::selected_context::package::fixture_assertions::assert_selected_kotlin_default_bridge(&source);
    }
}
