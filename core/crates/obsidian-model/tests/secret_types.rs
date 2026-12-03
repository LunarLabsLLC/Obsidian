use obsidian_model::{Field, Item, Template, TemplateField};

static_assertions::assert_not_impl_any!(Item: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(Field: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(Template: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(TemplateField: std::fmt::Debug, std::fmt::Display, Clone);
