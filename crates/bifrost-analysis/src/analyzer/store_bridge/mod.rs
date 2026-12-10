//! Engine integration kept above the store and resolution layers.
pub mod epoch;
#[allow(dead_code, unused_imports)]
pub mod fact_reference_edges;
pub mod go_graph;
pub(crate) mod graph_unit;
mod graph_workers;
pub mod jvm_graph;
pub mod native_graph;
#[doc(hidden)]
pub mod parsed_blob;
pub mod python_graph;
pub mod rust_graph;
pub use parsed_blob::AnalyzerStoreEngineExt;
#[cfg(any(test, feature = "test-support"))]
pub use parsed_blob::prepare_parsed_blob_at_generations;

#[cfg(any(test, feature = "test-support"))]
pub use parsed_blob::PythonEnvironmentPublicationEngineExt;
