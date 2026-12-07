pub mod diagnostics;
pub mod history;
pub mod score;

pub use diagnostics::{run_home_diagnostics, DiagnosticsContext};
pub use history::{append_history, clear_history, default_history_path, load_history};
pub use score::{compute_composite_score, is_claude_supported_country, ScoreInput};
