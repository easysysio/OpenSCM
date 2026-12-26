// api_spec.rs — the published OpenAPI files and the API routes agree.
//
// docs/api/openapi.yaml (/api/v1) is hand-written (0.12.0 design D7, 1.0.0
// design D11), so this fails when a route exists in src/api/mod.rs but not
// in the spec, or the other way round: the documentation cannot drift from
// what the server answers.
//
// Both sides are read as text by layout, not parsed: routes are the
// `.route(&p("/path"), get(..).post(..))` calls in api::router; the spec
// lists each path at two spaces of indentation under `paths:` and each method
// at four (the file's header says so). Reading by layout cannot tell whether
// the file is valid YAML, so a separate test parses it with a real parser.

use std::collections::BTreeSet;

fn routes() -> BTreeSet<(String, String)> {
    let src = include_str!("../src/api/mod.rs");
    let start = src.find("pub fn router").expect("api::router");
    let body = &src[start..];
    let route = regex::Regex::new(r#"\.route\(&p\("([^"]+)"\)"#).unwrap();
    let method = regex::Regex::new(r"\b(get|post|put|delete|patch)\(").unwrap();
    let starts: Vec<(usize, String)> = route.captures_iter(body)
        .map(|c| (c.get(0).unwrap().end(), c[1].to_string())).collect();
    let mut out = BTreeSet::new();
    for (i, (at, path)) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map(|n| n.0).unwrap_or(body.len());
        for m in method.captures_iter(&body[*at..end]) {
            out.insert((m[1].to_string(), path.clone()));
        }
    }
    assert!(out.len() > 20, "found only {} routes — is the reader out of date?", out.len());
    out
}

fn spec(yaml: &str) -> BTreeSet<(String, String)> {
    let path_re = regex::Regex::new(r"^  (/\S*):\s*$").unwrap();
    let method_re = regex::Regex::new(r"^    (get|post|put|delete|patch):").unwrap();
    let mut out = BTreeSet::new();
    let mut in_paths = false;
    let mut current: Option<String> = None;
    for line in yaml.lines() {
        if line.starts_with("paths:") { in_paths = true; continue; }
        if in_paths && !line.starts_with(' ') && !line.trim().is_empty() && !line.starts_with('#') { break; }
        if !in_paths { continue; }
        if let Some(c) = path_re.captures(line) { current = Some(c[1].to_string()); continue; }
        if let (Some(c), Some(p)) = (method_re.captures(line), &current) {
            out.insert((c[1].to_string(), p.clone()));
        }
    }
    out
}

#[test]
fn every_route_is_documented_and_every_documented_route_exists() {
    let routes = routes();
    let spec = spec(include_str!("../../docs/api/openapi.yaml"));
    let undocumented: Vec<_> = routes.difference(&spec).collect();
    let phantom: Vec<_> = spec.difference(&routes).collect();
    assert!(undocumented.is_empty(), "routes missing from docs/api/openapi.yaml: {undocumented:?}");
    assert!(phantom.is_empty(), "documented in openapi.yaml but not served: {phantom:?}");
}

// API tools (Swagger UI, Postman, generators) parse the file as YAML. From
// 1.0.0 to 1.2.2 they could not: an unquoted description held ": ".
#[test]
fn the_file_is_valid_yaml() {
    let v1 = include_str!("../../docs/api/openapi.yaml");
    let docs = yaml_rust2::YamlLoader::load_from_str(v1)
        .unwrap_or_else(|e| panic!("docs/api/openapi.yaml is not valid YAML: {e}"));
    assert_eq!(docs.len(), 1, "one YAML document expected");
    assert!(docs[0]["openapi"].as_str().is_some_and(|v| v.starts_with("3.1")));
    let paths = docs[0]["paths"].as_hash().expect("paths is a mapping");
    let listed: BTreeSet<String> = spec(v1).into_iter().map(|(_, p)| p).collect();
    let parsed: BTreeSet<String> = paths.keys().filter_map(|k| k.as_str().map(str::to_string)).collect();
    assert_eq!(parsed, listed, "the parsed paths differ from those read by layout");
}

// The file describes /api/v1, and nothing in it is deprecated.
#[test]
fn the_file_names_its_version() {
    let v1 = include_str!("../../docs/api/openapi.yaml");
    assert!(v1.contains("\n  - url: https://your-openscm-server/api/v1\n") && v1.contains("\n  version: v1\n"));
    assert!(!v1.contains("deprecated: true"));
}
