---
title: PHP
description: Query PHP named arguments, attributes, imports, and nullsafe calls with query_code.
---

> Last verified end to end: 2026-10-01 (`query_code` schema version 1).

For exact inbound and outbound symbol edges, proof tiers, and adapter-specific caveats, see [Reference Traversal](/code-query-tutorials/reference-traversal/).

PHP exposes instance, static, nullsafe, and object-creation calls; named arguments through `kwargs`; attributes through `decorators`; and namespace imports separately from trait composition.

## Fixture

<!-- code-query-fixture:php/app.php -->
```php
<?php
namespace App;

use App\Support\Formatter;
use App\Support\{Logger, Writer as WriterAlias};

#[Route('/run')]
class Service {
    use Loggable;

    public const LIMIT = -3;

    public function run(string $code): string {
        audit_named(code: $code);
        $formatted = Formatter::format($code);
        return $formatted;
    }
}

function audit_named(string $code): string {
    return $code;
}

$service = new Service();
$service?->run("input");
```

## Named arguments and static receivers

The named-argument query uses `kwargs` to distinguish `audit_named(code: $code)` from ordinary positional calls. A receiver constraint separately identifies the static formatter call.

<!-- code-query-case:named-call:rql -->
```lisp
(language php
  (call :callee (name "audit_named")
    :kwargs [(code (identifier :name "code" :capture "value"))]))
```

<!-- code-query-case:named-call:json -->
```json
{"languages":["php"],"match":{"kind":"call","callee":{"name":"audit_named"},"kwargs":{"code":{"kind":"identifier","name":"code","capture":"value"}}}}
```

<!-- code-query-case:named-call:expected -->
```json
{
  "results": [
    {
      "captures": [
        {"name": "value", "start_line": 14, "text": "$code"}
      ],
      "enclosing_symbol": "App.Service.run",
      "end_line": 14,
      "kind": "call",
      "language": "php",
      "result_type": "structural_match",
      "path": "php/app.php",
      "start_line": 14,
      "text": "audit_named(code: $code)"
    }
  ],
  "truncated": false
}
```

<!-- code-query-case:static-call:rql -->
```lisp
(language php (call :callee (name "format") :receiver (name "Formatter")))
```

<!-- code-query-case:static-call:json -->
```json
{"languages":["php"],"match":{"kind":"call","callee":{"name":"format"},"receiver":{"name":"Formatter"}}}
```

<!-- code-query-case:static-call:expected -->
```json
{
  "results": [
    {
      "enclosing_symbol": "App.Service.run",
      "end_line": 15,
      "kind": "call",
      "language": "php",
      "result_type": "structural_match",
      "path": "php/app.php",
      "start_line": 15,
      "text": "Formatter::format($code)"
    }
  ],
  "truncated": false
}
```

## Attributes, imports, and trait boundaries

PHP attributes are normalized as decorators. Namespace `use` declarations are imports, while `use Loggable` inside the class is trait composition and must not become an import match.

<!-- code-query-case:attribute:rql -->
```lisp
(language php (class :decorators [(name "Route")]))
```

<!-- code-query-case:attribute:json -->
```json
{"languages":["php"],"match":{"kind":"class","decorators":[{"name":"Route"}]}}
```

<!-- code-query-case:attribute:expected -->
```json
{
  "results": [
    {
      "enclosing_symbol": "App.Service",
      "end_line": 18,
      "kind": "class",
      "language": "php",
      "result_type": "structural_match",
      "path": "php/app.php",
      "start_line": 7,
      "text": "#[Route('/run')]…"
    }
  ],
  "truncated": false
}
```

<!-- code-query-case:import:rql -->
```lisp
(language php (import :module (name "WriterAlias")))
```

<!-- code-query-case:import:json -->
```json
{"languages":["php"],"match":{"kind":"import","module":{"name":"WriterAlias"}}}
```

<!-- code-query-case:import:expected -->
```json
{
  "results": [
    {
      "end_line": 5,
      "kind": "import",
      "language": "php",
      "result_type": "structural_match",
      "path": "php/app.php",
      "start_line": 5,
      "text": "use App\\Support\\{Logger, Writer as WriterAlias};"
    }
  ],
  "truncated": false
}
```

<!-- code-query-case:trait-not-import:rql -->
```lisp
(language php (import :module (name "Loggable")))
```

<!-- code-query-case:trait-not-import:json -->
```json
{"languages":["php"],"match":{"kind":"import","module":{"name":"Loggable"}}}
```

<!-- code-query-case:trait-not-import:expected -->
```json
{
  "results": [],
  "truncated": false
}
```

The adapter also exposes nullsafe calls, constructors, assignments, field access, literals, and lambdas. It deliberately does not reinterpret class-body trait composition as an import, so a zero-match result here is a correctness proof rather than a missing fallback.

## Traverse Indexed Types And Members

<!-- code-query-fixture:php/hierarchy.php -->
```php
<?php
class QueryRoot {
    public function rootMember() {}
}

class QueryLeaf extends QueryRoot {
    public function leafMember() {}
}
```

<!-- code-query-case:hierarchy-supertypes:rql -->
```lisp
(supertypes (enclosing-decl (language php (class :name "QueryLeaf"))))
```

<!-- code-query-case:hierarchy-supertypes:json -->
```json
{"languages":["php"],"match":{"kind":"class","name":"QueryLeaf"},"steps":[{"op":"enclosing_decl"},{"op":"supertypes"}]}
```

<!-- code-query-case:hierarchy-supertypes:expected -->
```json
{
  "results": [
    {
      "end_line": 4,
      "fq_name": "QueryRoot",
      "kind": "class",
      "language": "php",
      "path": "php/hierarchy.php",
      "provenance": [
        {
          "seed": {
            "end_line": 8,
            "kind": "class",
            "path": "php/hierarchy.php",
            "result_type": "structural_match",
            "start_line": 6
          },
          "steps": [
            {
              "op": "enclosing_decl",
              "result": {
                "end_line": 8,
                "fq_name": "QueryLeaf",
                "kind": "class",
                "path": "php/hierarchy.php",
                "result_type": "declaration",
                "start_line": 6
              }
            },
            {
              "op": "supertypes",
              "result": {
                "end_line": 4,
                "fq_name": "QueryRoot",
                "kind": "class",
                "path": "php/hierarchy.php",
                "result_type": "declaration",
                "start_line": 2
              }
            }
          ]
        }
      ],
      "result_type": "declaration",
      "signature": "class QueryRoot {",
      "start_line": 2
    }
  ],
  "truncated": false
}
```

<!-- code-query-case:hierarchy-subtype-members-owner:rql -->
```lisp
(owner (members (subtypes :depth 2 (enclosing-decl (language php (class :name "QueryRoot"))))))
```

<!-- code-query-case:hierarchy-subtype-members-owner:json -->
```json
{"languages":["php"],"match":{"kind":"class","name":"QueryRoot"},"steps":[{"op":"enclosing_decl"},{"op":"subtypes","depth":2},{"op":"members"},{"op":"owner"}]}
```

<!-- code-query-case:hierarchy-subtype-members-owner:expected -->
```json
{
  "results": [
    {
      "end_line": 8,
      "fq_name": "QueryLeaf",
      "kind": "class",
      "language": "php",
      "path": "php/hierarchy.php",
      "provenance": [
        {
          "seed": {
            "end_line": 4,
            "kind": "class",
            "path": "php/hierarchy.php",
            "result_type": "structural_match",
            "start_line": 2
          },
          "steps": [
            {
              "op": "enclosing_decl",
              "result": {
                "end_line": 4,
                "fq_name": "QueryRoot",
                "kind": "class",
                "path": "php/hierarchy.php",
                "result_type": "declaration",
                "start_line": 2
              }
            },
            {
              "op": "subtypes",
              "result": {
                "end_line": 8,
                "fq_name": "QueryLeaf",
                "kind": "class",
                "path": "php/hierarchy.php",
                "result_type": "declaration",
                "start_line": 6
              }
            },
            {
              "op": "members",
              "result": {
                "end_line": 7,
                "fq_name": "QueryLeaf.leafMember",
                "kind": "function",
                "path": "php/hierarchy.php",
                "result_type": "declaration",
                "start_line": 7
              }
            },
            {
              "op": "owner",
              "result": {
                "end_line": 8,
                "fq_name": "QueryLeaf",
                "kind": "class",
                "path": "php/hierarchy.php",
                "result_type": "declaration",
                "start_line": 6
              }
            }
          ]
        }
      ],
      "result_type": "declaration",
      "signature": "class QueryLeaf extends QueryRoot {",
      "start_line": 6
    }
  ],
  "truncated": false
}
```

## Match arms and control-flow roles

The match expression exposes its subject and body. Each arm exposes its ordered conditions as `elements` and its result as `value`; the default arm has no conditions. A counted `for` is a `loop`, while `foreach` is a `for_loop` with an iterable and binding. A reference binding is a unary expression wrapping the bound variable.

<!-- code-query-fixture:php/structural.php -->
```php
<?php
function classify($status, $items) {
    $label = match ($status) { 1, 2 => 'small', default => 'other' };
    $lookup = ['status' => $status];
    include $label;
    echo $status, $label;
    $command = `printf $label`;
    foreach ($items as &$item) { echo $item; }
    exit($label);
    return $label;
}
```

<!-- code-query-case:match-subject:rql -->
```lisp
(language php (match :test (identifier :name "status" :capture "subject")))
```

<!-- code-query-case:match-subject:json -->
```json
{"languages":["php"],"match":{"kind":"match","test":{"kind":"identifier","name":"status","capture":"subject"}}}
```

<!-- code-query-case:match-subject:expected -->
```json
{
  "results": [
    {
      "captures": [
        {
          "name": "subject",
          "start_line": 3,
          "text": "$status"
        }
      ],
      "enclosing_symbol": "classify",
      "end_line": 3,
      "kind": "match",
      "language": "php",
      "path": "php/structural.php",
      "result_type": "structural_match",
      "start_line": 3,
      "text": "match ($status) { 1, 2 => 'small', default => 'other' }"
    }
  ],
  "truncated": false
}
```

<!-- code-query-case:match-arm-conditions:rql -->
```lisp
(language php (match_arm :elements [(numeric_literal (text/regex "^1$")) (numeric_literal (text/regex "^2$"))] :value (string_literal :capture "result")))
```

<!-- code-query-case:match-arm-conditions:json -->
```json
{"languages":["php"],"match":{"kind":"match_arm","elements":[{"kind":"numeric_literal","text":{"regex":"^1$"}},{"kind":"numeric_literal","text":{"regex":"^2$"}}],"value":{"kind":"string_literal","capture":"result"}}}
```

<!-- code-query-case:match-arm-conditions:expected -->
```json
{
  "diagnostics": [
    {
      "code": "structural_role_coverage_incomplete",
      "impact": "incomplete",
      "incompleteness": "content",
      "language": "workspace",
      "message": "php/structural.php:3 (bytes 91..109): elements role coverage is unknown; ordered role matching is incomplete",
      "withheld_rows_path": "php/structural.php"
    }
  ],
  "results": [
    {
      "captures": [
        {
          "name": "result",
          "start_line": 3,
          "text": "'small'"
        }
      ],
      "enclosing_symbol": "classify",
      "end_line": 3,
      "kind": "match_arm",
      "language": "php",
      "path": "php/structural.php",
      "result_type": "structural_match",
      "start_line": 3,
      "text": "1, 2 => 'small'"
    }
  ],
  "truncated": false
}
```

<!-- code-query-case:foreach-reference:rql -->
```lisp
(language php (for_loop :iterable (identifier :name "items") :binding (unary_expression :operand (identifier :name "item" :capture "item"))))
```

<!-- code-query-case:foreach-reference:json -->
```json
{"languages":["php"],"match":{"kind":"for_loop","iterable":{"kind":"identifier","name":"items"},"binding":{"kind":"unary_expression","operand":{"kind":"identifier","name":"item","capture":"item"}}}}
```

<!-- code-query-case:foreach-reference:expected -->
```json
{
  "results": [
    {
      "captures": [
        {
          "name": "item",
          "start_line": 8,
          "text": "$item"
        }
      ],
      "enclosing_symbol": "classify",
      "end_line": 8,
      "kind": "for_loop",
      "language": "php",
      "path": "php/structural.php",
      "result_type": "structural_match",
      "start_line": 8,
      "text": "foreach ($items as &$item) { echo $item; }"
    }
  ],
  "truncated": false
}
```

The following queries select an array entry, an included operand, output arguments, a shell command part, and an exit value. These roles identify the syntax directly.

<!-- code-query-case:collection-entry:rql -->
```lisp
(language php (collection_entry :key (string_literal :capture "key") :value (identifier :name "status" :capture "value")))
```

<!-- code-query-case:collection-entry:json -->
```json
{"languages":["php"],"match":{"kind":"collection_entry","key":{"kind":"string_literal","capture":"key"},"value":{"kind":"identifier","name":"status","capture":"value"}}}
```

<!-- code-query-case:collection-entry:expected -->
```json
{
  "results": [
    {
      "captures": [
        {
          "name": "value",
          "start_line": 4,
          "text": "$status"
        },
        {
          "name": "key",
          "start_line": 4,
          "text": "'status'"
        }
      ],
      "enclosing_symbol": "classify",
      "end_line": 4,
      "kind": "collection_entry",
      "language": "php",
      "path": "php/structural.php",
      "result_type": "structural_match",
      "start_line": 4,
      "text": "'status' => $status"
    }
  ],
  "truncated": false
}
```

<!-- code-query-case:include-operand:rql -->
```lisp
(language php (include :operator (text/regex "^include$") :operand (identifier :name "label" :capture "path")))
```

<!-- code-query-case:include-operand:json -->
```json
{"languages":["php"],"match":{"kind":"include","operator":{"text":{"regex":"^include$"}},"operand":{"kind":"identifier","name":"label","capture":"path"}}}
```

<!-- code-query-case:include-operand:expected -->
```json
{
  "results": [
    {
      "captures": [
        {
          "name": "path",
          "start_line": 5,
          "text": "$label"
        }
      ],
      "enclosing_symbol": "classify",
      "end_line": 5,
      "kind": "include",
      "language": "php",
      "path": "php/structural.php",
      "result_type": "structural_match",
      "start_line": 5,
      "text": "include $label"
    }
  ],
  "truncated": false
}
```

<!-- code-query-case:output-arguments:rql -->
```lisp
(language php (output :operator (text/regex "^echo$") :args [(identifier :name "status" :capture "first") (identifier :name "label" :capture "second")]))
```

<!-- code-query-case:output-arguments:json -->
```json
{"languages":["php"],"match":{"kind":"output","operator":{"text":{"regex":"^echo$"}},"args":[{"kind":"identifier","name":"status","capture":"first"},{"kind":"identifier","name":"label","capture":"second"}]}}
```

<!-- code-query-case:output-arguments:expected -->
```json
{
  "results": [
    {
      "captures": [
        {
          "name": "first",
          "start_line": 6,
          "text": "$status"
        },
        {
          "name": "second",
          "start_line": 6,
          "text": "$label"
        }
      ],
      "enclosing_symbol": "classify",
      "end_line": 6,
      "kind": "output",
      "language": "php",
      "path": "php/structural.php",
      "result_type": "structural_match",
      "start_line": 6,
      "text": "echo $status, $label;"
    }
  ],
  "truncated": false
}
```

<!-- code-query-case:shell-parts:rql -->
```lisp
(language php (shell_command :parts [(identifier :name "label" :capture "argument")]))
```

<!-- code-query-case:shell-parts:json -->
```json
{"languages":["php"],"match":{"kind":"shell_command","parts":[{"kind":"identifier","name":"label","capture":"argument"}]}}
```

<!-- code-query-case:shell-parts:expected -->
```json
{
  "results": [
    {
      "captures": [
        {
          "name": "argument",
          "start_line": 7,
          "text": "$label"
        }
      ],
      "enclosing_symbol": "classify",
      "end_line": 7,
      "kind": "shell_command",
      "language": "php",
      "path": "php/structural.php",
      "result_type": "structural_match",
      "start_line": 7,
      "text": "`printf $label`"
    }
  ],
  "truncated": false
}
```

<!-- code-query-case:exit-value:rql -->
```lisp
(language php (exit :value (identifier :name "label" :capture "value")))
```

<!-- code-query-case:exit-value:json -->
```json
{"languages":["php"],"match":{"kind":"exit","value":{"kind":"identifier","name":"label","capture":"value"}}}
```

<!-- code-query-case:exit-value:expected -->
```json
{
  "results": [
    {
      "captures": [
        {
          "name": "value",
          "start_line": 9,
          "text": "$label"
        }
      ],
      "enclosing_symbol": "classify",
      "end_line": 9,
      "kind": "exit",
      "language": "php",
      "path": "php/structural.php",
      "result_type": "structural_match",
      "start_line": 9,
      "text": "exit($label);"
    }
  ],
  "truncated": false
}
```
