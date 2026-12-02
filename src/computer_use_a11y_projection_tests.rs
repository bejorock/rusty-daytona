use super::*;
use crate::PreparedToolbox;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const TOKEN: &str = "a11y-projection-bearer-sentinel";
const NODE: &str =
    r#"{"id":"i","role":"r","name":"n","bounds":{"x":0,"y":0,"width":0,"height":0},"states":[]}"#;

// Every case exercises the public operation through an actual loopback server.
async fn exchange(body: &str, find: bool, depth: Option<u16>) -> ResultValue {
    assert!(body.len() <= 65_536);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "http://{}/projection-endpoint-sentinel",
        listener.local_addr().unwrap()
    );
    let prepared = PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: TOKEN.into(),
            expires_at: "expiry".into(),
        },
    };
    let body = body.as_bytes().to_vec();
    let (done, finished) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = timeout(WATCH, stream.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(n, 0);
            request.extend_from_slice(&chunk[..n]);
            assert!(request.len() < 16_384);
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let headers = std::str::from_utf8(&request).unwrap();
        let path = if find {
            "POST /projection-endpoint-sentinel/computeruse/a11y/find "
        } else {
            "GET /projection-endpoint-sentinel/computeruse/a11y/tree?"
        };
        assert!(headers.starts_with(path));
        assert!(headers
            .lines()
            .any(|line| line.eq_ignore_ascii_case(&format!("authorization: Bearer {TOKEN}"))));
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        drop(stream);
        timeout(WATCH, finished).await.unwrap().unwrap();
        assert!(timeout(Duration::from_millis(5), listener.accept())
            .await
            .is_err());
    });
    let result = if find {
        ResultValue::Find(
            timeout(
                WATCH,
                prepared.accessibility_find(
                    ComputerUseA11yScope::All,
                    ComputerUseA11yFindOptions::default(),
                ),
            )
            .await
            .unwrap(),
        )
    } else {
        ResultValue::Tree(
            timeout(
                WATCH,
                prepared.accessibility_tree(ComputerUseA11yScope::All, None, depth),
            )
            .await
            .unwrap(),
        )
    };
    done.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

enum ResultValue {
    Tree(Result<ComputerUseA11yTree, Error>),
    Find(Result<ComputerUseA11yFindResult, Error>),
}

async fn tree(body: &str, depth: Option<u16>) -> Result<ComputerUseA11yTree, Error> {
    match exchange(body, false, depth).await {
        ResultValue::Tree(v) => v,
        ResultValue::Find(_) => unreachable!(),
    }
}
async fn find(body: &str) -> Result<ComputerUseA11yFindResult, Error> {
    match exchange(body, true, None).await {
        ResultValue::Find(v) => v,
        ResultValue::Tree(_) => unreachable!(),
    }
}
fn tree_body(node: &str) -> String {
    format!(r#"{{"root":{node},"truncated":false}}"#)
}
fn find_body(nodes: &str) -> String {
    format!(r#"{{"matches":[{nodes}],"truncated":false}}"#)
}
async fn invalid_tree(body: &str) {
    assert!(
        matches!(tree(body, None).await, Err(Error::InvalidResponse)),
        "{body}"
    );
}
async fn invalid_find(body: &str) {
    assert!(
        matches!(find(body).await, Err(Error::InvalidResponse)),
        "{body}"
    );
}

#[tokio::test]
async fn required_envelopes_and_nodes_are_strict() {
    for body in [
        "null",
        "[]",
        "{}",
        r#"{"root":null,"truncated":false}"#,
        r#"{"root":[],"truncated":false}"#,
        r#"{"root":{},"truncated":null}"#,
        r#"{"root":{},"truncated":0}"#,
        r#"{"root":{}}"#,
    ] {
        invalid_tree(body).await;
    }
    for body in [
        "null",
        "[]",
        "{}",
        r#"{"matches":null,"truncated":false}"#,
        r#"{"matches":{},"truncated":false}"#,
        r#"{"matches":[],"truncated":null}"#,
        r#"{"matches":[],"truncated":1}"#,
        r#"{"matches":[]}"#,
        r#"{"matches":[null],"truncated":false}"#,
    ] {
        invalid_find(body).await;
    }
    for node in [
        "null",
        "[]",
        "{}",
        r#"{"id":null,"role":"r","name":"n","bounds":{},"states":[]}"#,
        r#"{"id":"i","role":false,"name":"n","bounds":{},"states":[]}"#,
        r#"{"id":"i","role":"r","name":0,"bounds":{},"states":[]}"#,
        r#"{"id":"i","role":"r","name":"n","bounds":null,"states":[]}"#,
        r#"{"id":"i","role":"r","name":"n","bounds":{"x":0,"y":0,"width":0,"height":0}}"#,
        r#"{"id":"i","role":"r","name":"n","bounds":{"x":0,"y":0,"width":0,"height":0},"states":null}"#,
        r#"{"id":"i","role":"r","name":"n","bounds":{"x":0,"y":0,"width":0,"height":0},"states":["ok",false]}"#,
    ] {
        invalid_tree(&tree_body(node)).await;
    }
    invalid_find(&find_body(&format!("{NODE},{{}}"))).await;
}

#[tokio::test]
async fn signed_bounds_and_numeric_lexemes() {
    let node = r#"{"id":"","role":"","name":"","bounds":{"x":-2147483648,"y":2147483647,"width":-0,"height":-1},"states":[],"ignored":-0}"#;
    let result = tree(&tree_body(node), None).await.unwrap();
    let bounds = result.root().bounds();
    let copy = bounds;
    assert_eq!(
        (copy.x(), copy.y(), copy.width(), copy.height()),
        (i32::MIN, i32::MAX, 0, -1)
    );
    assert_eq!(
        (
            result.root().expose_id(),
            result.root().expose_role(),
            result.root().expose_name()
        ),
        ("", "", "")
    );
    for field in ["x", "y", "width", "height"] {
        for value in [
            "0.0",
            "-0.0",
            "1e0",
            "1E+0",
            "2147483648",
            "-2147483649",
            "true",
            "\"0\"",
            "null",
        ] {
            let mut fields = [
                "\"x\":0".to_string(),
                "\"y\":0".to_string(),
                "\"width\":0".to_string(),
                "\"height\":0".to_string(),
            ];
            let index = ["x", "y", "width", "height"]
                .iter()
                .position(|v| *v == field)
                .unwrap();
            fields[index] = format!("\"{field}\":{value}");
            let node = format!(
                r#"{{"id":"i","role":"r","name":"n","bounds":{{{}}},"states":[]}}"#,
                fields.join(",")
            );
            invalid_tree(&tree_body(&node)).await;
        }
    }
    for field in ["x", "y", "width", "height"] {
        let node = NODE
            .replace(&format!("\"{field}\":0,"), "")
            .replace(&format!(",\"{field}\":0"), "");
        invalid_tree(&tree_body(&node)).await;
    }
}

#[tokio::test]
async fn optional_values_children_order_and_exact_flag() {
    let missing = tree(&tree_body(NODE), None).await.unwrap();
    let n = missing.root();
    assert!(
        n.expose_description().is_none()
            && n.expose_value().is_none()
            && n.expose_actions().is_none()
            && n.children().is_none()
    );
    assert!(!n.value_truncated());
    let null = NODE.replace("\"states\":[]", "\"states\":[],\"description\":null,\"value\":null,\"actions\":null,\"children\":null,\"valueTruncated\":null,\"value_truncated\":true");
    let result = tree(&tree_body(&null), None).await.unwrap();
    let n = result.root();
    assert!(
        n.expose_description().is_none()
            && n.expose_value().is_none()
            && n.expose_actions().is_none()
            && n.children().is_none()
    );
    assert!(!n.value_truncated());
    let empty = NODE.replace("\"states\":[]", "\"states\":[],\"description\":\"\",\"value\":\"\",\"actions\":[],\"children\":[],\"valueTruncated\":true");
    let result = tree(&tree_body(&empty), None).await.unwrap();
    let n = result.root();
    assert_eq!(n.expose_description(), Some(""));
    assert_eq!(n.expose_value(), Some(""));
    assert_eq!(n.expose_actions().unwrap().len(), 0);
    assert_eq!(n.children().unwrap().len(), 0);
    assert!(n.value_truncated());
    assert!(!result.truncated());
    let child = NODE.replace("\"id\":\"i\"", "\"id\":\"child\"");
    let parent = NODE.replace(
        "\"states\":[]",
        &format!(
            "\"states\":[\"s\",\"s\"],\"actions\":[\"a\",\"a\"],\"children\":[{child},{child}]"
        ),
    );
    let result = find(&format!(
        r#"{{"matches":[{parent},{child},{child}],"truncated":true}}"#
    ))
    .await
    .unwrap();
    assert!(result.truncated());
    assert_eq!(result.matches().len(), 3);
    let n = &result.matches()[0];
    assert_eq!(n.expose_states(), ["s", "s"]);
    assert_eq!(n.expose_actions().unwrap(), ["a", "a"]);
    assert_eq!(
        n.children()
            .unwrap()
            .iter()
            .map(|c| c.expose_id())
            .collect::<Vec<_>>(),
        ["child", "child"]
    );
    assert_eq!(
        result.matches()[1].expose_id(),
        result.matches()[2].expose_id()
    );
    for extra in [
        r#""description":1"#,
        r#""value":false"#,
        r#""actions":{}"#,
        r#""actions":["a",1]"#,
        r#""children":{}"#,
        r#""children":[null]"#,
        r#""children":[{}]"#,
        r#""valueTruncated":1"#,
    ] {
        invalid_tree(&tree_body(
            &NODE.replace("\"states\":[]", &format!("\"states\":[],{extra}")),
        ))
        .await;
    }
}

#[tokio::test]
async fn strict_document_aliases_and_duplicate_keys() {
    for body in [
        r#"{"root":{},"truncated":false,"truncated":true}"#.to_string(),
        tree_body(&NODE.replace("\"id\":\"i\"", "\"id\":\"i\",\"id\":\"j\"")),
        tree_body(&NODE.replace("\"x\":0", "\"x\":0,\"x\":1")),
        tree_body(&NODE.replace("\"states\":[]", "\"states\":[],\"extra\":{\"a\":1,\"a\":2}")),
        format!("{} trailing", tree_body(NODE)),
        format!("{} {{}}", tree_body(NODE)),
        tree_body(&NODE.replace("\"states\":[]", "\"states\":[],\"extra\":[1,]")),
        tree_body(&NODE.replace("\"states\":[]", "\"states\":[],\"extra\":1e9999")),
        tree_body(&NODE.replace(
            "\"states\":[]",
            &format!(
                "\"states\":[],\"extra\":{}{}",
                "[".repeat(150),
                "]".repeat(150)
            ),
        )),
    ] {
        invalid_tree(&body).await;
    }
    invalid_tree(&format!(r#"{{"Root":{NODE},"truncated":false}}"#)).await;
    invalid_find(&format!(r#"{{"Matches":[{NODE}],"truncated":false}}"#)).await;
    invalid_find(&format!(r#"{{"matches":[{NODE}],"Truncated":false}}"#)).await;
    let result = tree(
        &tree_body(&NODE.replace(
            "\"states\":[]",
            "\"states\":[],\"value_truncated\":true,\"ignored\":{\"num\":-0}",
        )),
        None,
    )
    .await
    .unwrap();
    assert!(!result.root().value_truncated());
}

fn parent_with_children(children: &[String]) -> String {
    NODE.replace(
        "\"states\":[]",
        &format!("\"states\":[],\"children\":[{}]", children.join(",")),
    )
}

#[tokio::test]
async fn aggregate_node_limit_and_precedence() {
    // 128 nested under one root plus 127 separate roots = 256 aggregate.
    let nested = parent_with_children(&vec![NODE.to_string(); 128]);
    let mut roots = vec![nested];
    roots.extend(vec![NODE.to_string(); 127]);
    let body = find_body(&roots.join(","));
    assert!(body.len() < 65_536);
    let value = find(&body).await.unwrap();
    assert_eq!(value.matches().len(), 128);
    assert_eq!(value.matches()[0].children().unwrap().len(), 128);
    assert!(!value.truncated());
    roots.push(NODE.to_string());
    assert!(matches!(
        find(&find_body(&roots.join(","))).await,
        Err(Error::ResponseTooLarge)
    ));
    let root256 = parent_with_children(&vec![NODE.to_string(); 255]);
    assert_eq!(
        tree(&tree_body(&root256), None)
            .await
            .unwrap()
            .root()
            .children()
            .unwrap()
            .len(),
        255
    );
    let root257 = parent_with_children(&vec![NODE.to_string(); 256]);
    assert!(matches!(
        tree(&tree_body(&root257), None).await,
        Err(Error::ResponseTooLarge)
    ));
    // A malformed earlier node wins over the later aggregate count overflow.
    let mut malformed = roots.clone();
    malformed[0] = malformed[0].replacen("\"id\":\"i\"", "\"id\":null", 1);
    assert!(matches!(
        find(&find_body(&malformed.join(","))).await,
        Err(Error::InvalidResponse)
    ));
    // The 257th node is too deep: depth is checked before count.
    let mut children = vec![NODE.to_string(); 254];
    children.push(parent_with_children(&[NODE.to_string()]));
    let over_depth = parent_with_children(&children);
    assert!(matches!(
        tree(&tree_body(&over_depth), Some(1)).await,
        Err(Error::InvalidResponse)
    ));
    // Envelope is validated before traversal and the node cap.
    assert!(matches!(
        find(&format!(
            r#"{{"matches":[{}],"truncated":null}}"#,
            roots.join(",")
        ))
        .await,
        Err(Error::InvalidResponse)
    ));
}

#[tokio::test]
async fn debug_is_fully_redacted_for_actual_values() {
    let node = r#"{"id":"sensitive-id-sentinel","role":"sensitive-role-sentinel","name":"sensitive-name-sentinel","bounds":{"x":1876543210,"y":1765432109,"width":1234567890,"height":1987654321},"states":["sensitive-state-sentinel"],"description":"sensitive-description-sentinel","value":"sensitive-value-sentinel","actions":["sensitive-action-sentinel"],"children":[],"valueTruncated":true}"#;
    let tree = tree(&format!(r#"{{"root":{node},"truncated":true}}"#), None)
        .await
        .unwrap();
    let result = find(&format!(r#"{{"matches":[{node}],"truncated":true}}"#))
        .await
        .unwrap();
    let n = tree.root();
    assert_eq!(n.expose_id(), "sensitive-id-sentinel");
    assert_eq!(n.expose_role(), "sensitive-role-sentinel");
    assert_eq!(n.expose_name(), "sensitive-name-sentinel");
    assert_eq!(
        n.expose_description(),
        Some("sensitive-description-sentinel")
    );
    assert_eq!(n.expose_value(), Some("sensitive-value-sentinel"));
    assert_eq!(n.expose_states(), ["sensitive-state-sentinel"]);
    assert_eq!(n.expose_actions().unwrap(), ["sensitive-action-sentinel"]);
    assert!(n.value_truncated() && tree.truncated() && result.truncated());
    for rendered in [
        format!("{tree:?}"),
        format!("{result:?}"),
        format!("{n:?}"),
        format!("{:?}", n.bounds()),
    ] {
        for sensitive in [
            "sensitive-",
            "1876543210",
            "1765432109",
            "1234567890",
            "1987654321",
            "true",
            "false",
            "children",
            "truncated",
            "states",
            "bounds",
        ] {
            assert!(
                !rendered.contains(sensitive),
                "debug leaked {sensitive}: {rendered}"
            );
        }
    }
}
