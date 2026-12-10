pub mod attributed;
pub mod compose;
pub mod finding;
pub mod output_product;
pub mod plan;
pub mod summary_result;
pub use brokk_bifrost_flow_api::taint::*;
pub use brokk_bifrost_flow_api::taint::{edge_function::*, model::*};
pub use finding::*;
pub use plan::*;
pub use summary_result::{TaintFact, TaintSummaryResult};

pub mod production;
pub use production::{
    ProductionTaintAnalysisResult, ProductionTaintPhaseMetrics, TaintProjectionLimits,
};
