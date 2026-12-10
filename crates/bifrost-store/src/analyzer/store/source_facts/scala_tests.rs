#[cfg(test)]
#[cfg(not(test))]
use std::cell::Cell;

#[cfg(test)]
#[cfg(not(test))]
use crate::analyzer::Language;

#[cfg(test)]
#[cfg(not(test))]
use crate::analyzer::store::AnalyzerStore;

#[cfg(test)]
#[cfg(not(test))]
use crate::analyzer::store::test_support::{oid_for, parse_state};

#[cfg(test)]
#[cfg(not(test))]
use crate::inline_project::InlineTestProject;

#[cfg(test)]
#[cfg(not(test))]
use brokk_bifrost_core::analyzer::scala_facts::{ScalaDeclarationKind, ScalaDeclarationVisibility};

#[doc(hidden)]
pub const SOURCE: &str = r#"package example

type Names = List[String]

enum Color {
  case Red
  case Green
}

case class Box[A](value: A)(using label: String)
case class Empty
class PublicClass
trait PublicTrait
object PublicObject
abstract class AbstractClass
sealed trait SealedTrait
final class FinalClass
class Surface {
  protected def inherited: Int = 1
  private def hidden: Int = 2
  def public: Int = 3
}

def render(value: List[Map[String, String]] = Nil)(using suffix: String): String = {
  val local: String = suffix
  value.mkString(local)
}
def transform(f: (String, Int) => List[String], values: List[String]): List[String] = values
def selected: Color.Red.type = Color.Red
"#;

#[doc(hidden)]
pub fn assert_invalid_manifest_inputs(
    original: brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts,
) {
    use super::scala_publication::SOURCE_STORAGE;
    use brokk_bifrost_core::cancellation::CancellationToken;
    for case in 0..3 {
        let mut source = original.clone();
        let facts = source.scala.as_mut().unwrap();
        match case {
            0 => facts.declarations[0].field_type_path = Some(vec![]),
            1 => {
                let callable = facts
                    .declarations
                    .iter_mut()
                    .find_map(|fact| fact.callable.as_mut())
                    .unwrap();
                callable.parameter_defaults.clear();
            }
            _ => {
                let callable = facts
                    .declarations
                    .iter_mut()
                    .find_map(|fact| fact.callable.as_mut())
                    .unwrap();
                callable.return_type_is_singleton = true;
                callable.return_type_expression = None;
            }
        }
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_scala_declaration_manifests(blob_id INTEGER)")
            .unwrap();
        let tx = conn.transaction().unwrap();
        let error =
            (SOURCE_STORAGE.insert)(&tx, 73, &source, &CancellationToken::new()).unwrap_err();
        assert!(error.is_corrupt(), "{error}");
        assert!(
            error.to_string().contains(
                "Scala source manifest for blob 73 has invalid ordered syntax or ownership"
            ),
            "{error}"
        );
        let manifests: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM source_scala_declaration_manifests",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(manifests, 0);
    }
}
