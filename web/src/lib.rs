use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::Value;
use wasm_bindgen::JsCast;
use web_sys::{Blob, FormData, Url};

#[derive(Clone, PartialEq)]
enum Page {
    List,
    Submit,
    Detail(String),
}

fn local_storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok().flatten()
}

fn load_key() -> String {
    local_storage()
        .and_then(|storage| storage.get_item("argus_api_key").ok().flatten())
        .unwrap_or_default()
}

fn save_key(key: &str) {
    if let Some(storage) = local_storage() {
        let _ = storage.set_item("argus_api_key", key);
    }
}

fn api_url(path: &str) -> String {
    format!("/api/v1{path}")
}

async fn api_value(
    method: &str,
    path: &str,
    key: &str,
    body: Option<String>,
) -> Result<Value, String> {
    let auth = format!("Bearer {key}");
    let response = match method {
        "GET" => Request::get(&api_url(path))
            .header("Authorization", &auth)
            .send()
            .await
            .map_err(|error| error.to_string())?,
        "POST" => {
            let builder = Request::post(&api_url(path)).header("Authorization", &auth);
            let builder = if body.is_some() {
                builder.header("Content-Type", "application/json")
            } else {
                builder
            };
            let request = builder
                .body(body.unwrap_or_default())
                .map_err(|error| error.to_string())?;
            request.send().await.map_err(|error| error.to_string())?
        }
        _ => return Err("unsupported method".into()),
    };
    let status = response.status();
    let text = response.text().await.map_err(|error| error.to_string())?;
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}: {text}"));
    }
    serde_json::from_str(&text).map_err(|error| format!("invalid JSON: {error}"))
}

async fn download_artifact(path: &str, filename: &str, key: &str) -> Result<(), String> {
    let response = Request::get(&api_url(path))
        .header("Authorization", &format!("Bearer {key}"))
        .send()
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status();
    if !(200..300).contains(&status) {
        let text = response.text().await.unwrap_or_default();
        return Err(format!("HTTP {status}: {text}"));
    }
    let bytes = response.binary().await.map_err(|error| error.to_string())?;
    let array = js_sys::Uint8Array::from(bytes.as_slice());
    let parts = js_sys::Array::new();
    parts.push(&array);
    let blob = Blob::new_with_u8_array_sequence(&parts).map_err(|error| format!("{error:?}"))?;
    let url = Url::create_object_url_with_blob(&blob).map_err(|error| format!("{error:?}"))?;
    let document = web_sys::window()
        .and_then(|window| window.document())
        .ok_or_else(|| "document unavailable".to_string())?;
    let anchor = document
        .create_element("a")
        .map_err(|error| format!("{error:?}"))?
        .dyn_into::<web_sys::HtmlAnchorElement>()
        .map_err(|_| "anchor creation failed".to_string())?;
    anchor.set_href(&url);
    anchor.set_download(filename);
    anchor.click();
    let _ = Url::revoke_object_url(&url);
    Ok(())
}

#[component]
fn App() -> impl IntoView {
    console_error_panic_hook::set_once();
    let key = RwSignal::new(load_key());
    let page = RwSignal::new(Page::List);
    let message = RwSignal::new(String::new());
    let analyses = RwSignal::new(Vec::<Value>::new());
    let detail = RwSignal::new(Option::<Value>::None);
    let report = RwSignal::new(Option::<Value>::None);
    let events = RwSignal::new(Vec::<Value>::new());
    let network = RwSignal::new(Option::<Value>::None);
    let loading = RwSignal::new(false);

    let refresh_list = move || {
        let key = key.get_untracked();
        if key.is_empty() {
            message.set("Enter an API key first".into());
            return;
        }
        spawn_local(async move {
            match api_value("GET", "/analyses?limit=100", &key, None).await {
                Ok(value) => {
                    let items = value["items"].as_array().cloned().unwrap_or_default();
                    analyses.set(items);
                    message.set(String::new());
                }
                Err(error) => message.set(error),
            }
        });
    };

    let load_detail = move |id: String| {
        let key = key.get_untracked();
        if key.is_empty() {
            message.set("Enter an API key first".into());
            return;
        }
        loading.set(true);
        spawn_local(async move {
            let analysis_path = format!("/analyses/{id}");
            match api_value("GET", &analysis_path, &key, None).await {
                Ok(analysis) => {
                    detail.set(Some(analysis.clone()));
                    let status = analysis["status"].as_str().unwrap_or("");
                    if let Ok(value) = api_value(
                        "GET",
                        &format!("{analysis_path}/events?limit=200"),
                        &key,
                        None,
                    )
                    .await
                    {
                        events.set(value["items"].as_array().cloned().unwrap_or_default());
                    }
                    if let Ok(value) =
                        api_value("GET", &format!("{analysis_path}/network"), &key, None).await
                    {
                        network.set(Some(value));
                    } else {
                        network.set(None);
                    }
                    if matches!(status, "completed" | "failed" | "cancelled")
                        && let Ok(value) =
                            api_value("GET", &format!("{analysis_path}/report"), &key, None).await
                    {
                        report.set(Some(value));
                    } else {
                        report.set(None);
                    }
                    message.set(String::new());
                }
                Err(error) => message.set(error),
            }
            loading.set(false);
        });
    };

    // Poll the selected analysis while it is non-terminal.
    let interval = gloo_timers::callback::Interval::new(2500, move || {
        if let Page::Detail(id) = page.get_untracked() {
            let key_value = key.get_untracked();
            if key_value.is_empty() {
                return;
            }
            let current_status = detail
                .get_untracked()
                .and_then(|value| value["status"].as_str().map(str::to_string))
                .unwrap_or_default();
            if matches!(
                current_status.as_str(),
                "completed" | "failed" | "cancelled"
            ) {
                return;
            }
            spawn_local(async move {
                if let Ok(value) =
                    api_value("GET", &format!("/analyses/{id}"), &key_value, None).await
                {
                    detail.set(Some(value));
                }
            });
        }
    });
    std::mem::forget(interval);

    let open_detail = move |id: String| {
        page.set(Page::Detail(id.clone()));
        detail.set(None);
        report.set(None);
        events.set(Vec::new());
        network.set(None);
        load_detail(id);
    };

    view! {
        <header class="topbar">
            <div>
                <h1>"ARGUS"</h1>
                <span class="subtitle">"Malware behavior analysis"</span>
            </div>
            <nav>
                <button on:click=move |_| { page.set(Page::List); refresh_list(); }>"Analyses"</button>
                <button on:click=move |_| page.set(Page::Submit)>"Submit"</button>
            </nav>
            <div class="auth">
                <input
                    type="password"
                    placeholder="API key"
                    prop:value=move || key.get()
                    on:input=move |event| key.set(event_target_value(&event))
                />
                <button on:click=move |_| {
                    save_key(&key.get_untracked());
                    message.set("API key saved in this browser".into());
                    refresh_list();
                }>"Save key"</button>
            </div>
        </header>
        <main>
            {move || {
                if !message.get().is_empty() {
                    Some(view! { <p class="banner">{move || message.get()}</p> })
                } else {
                    None
                }
            }}
            {move || match page.get() {
                Page::List => view! {
                    <section>
                        <div class="row">
                            <h2>"Analyses"</h2>
                            <button on:click=move |_| refresh_list()>"Refresh"</button>
                        </div>
                        <table>
                            <thead><tr><th>"ID"</th><th>"Status"</th><th>"Profile"</th><th>"Network"</th><th>"Created"</th></tr></thead>
                            <tbody>
                                {move || analyses.get().into_iter().map(|item| {
                                    let id = item["id"].as_str().unwrap_or("").to_string();
                                    let id_for_click = id.clone();
                                    view! {
                                        <tr class="clickable" on:click=move |_| open_detail(id_for_click.clone())>
                                            <td class="mono">{id.clone()}</td>
                                            <td>{item["status"].as_str().unwrap_or("").to_string()}</td>
                                            <td>{item["profile"].as_str().unwrap_or("").to_string()}</td>
                                            <td>{item["network_mode"].as_str().unwrap_or("").to_string()}</td>
                                            <td>{item["created_at"].as_str().unwrap_or("").to_string()}</td>
                                        </tr>
                                    }
                                }).collect_view()}
                            </tbody>
                        </table>
                    </section>
                }.into_any(),
                Page::Submit => view! {
                    <SubmitPage key=key message=message on_created=move |id: String| open_detail(id) />
                }.into_any(),
                Page::Detail(id) => {
                    let id_for_reload = id.clone();
                    let id_for_cancel = id.clone();
                    let id_for_stix = id.clone();
                    let id_for_report = id.clone();
                    let key_for_stix = key;
                    view! {
                        <section>
                            <div class="row">
                                <h2>"Analysis " <span class="mono">{id.clone()}</span></h2>
                                <div class="actions">
                                    <button on:click=move |_| load_detail(id_for_reload.clone())>"Refresh"</button>
                                    <button on:click={
                                        let id = id_for_cancel.clone();
                                        move |_| {
                                            let id = id.clone();
                                            let key = key.get_untracked();
                                            spawn_local(async move {
                                                match api_value("POST", &format!("/analyses/{id}/cancel"), &key, None).await {
                                                    Ok(_) => { message.set("Cancellation requested".into()); load_detail(id); }
                                                    Err(error) => message.set(error),
                                                }
                                            });
                                        }
                                    }>"Cancel"</button>
                                    <button on:click={
                                        let id = id_for_report.clone();
                                        move |_| {
                                            let id = id.clone();
                                            let key = key.get_untracked();
                                            spawn_local(async move {
                                                if let Err(error) = download_artifact(&format!("/analyses/{id}/report"), "report.json", &key).await {
                                                    message.set(error);
                                                }
                                            });
                                        }
                                    }>"Download report"</button>
                                    <button on:click={
                                        let id = id_for_stix;
                                        move |_| {
                                            let id = id.clone();
                                            let key = key_for_stix.get_untracked();
                                            spawn_local(async move {
                                                if let Err(error) = download_artifact(&format!("/analyses/{id}/stix"), "stix.json", &key).await {
                                                    message.set(error);
                                                }
                                            });
                                        }
                                    }>"Download STIX"</button>
                                </div>
                            </div>
                            {move || if loading.get() { Some(view! { <p>"Loading…"</p> }) } else { None }}
                            {move || detail.get().map(|analysis| view! {
                                <div class="cards">
                                    <div class="card"><span>"Status"</span><strong>{analysis["status"].as_str().unwrap_or("").to_string()}</strong></div>
                                    <div class="card"><span>"Network"</span><strong>{analysis["network_mode"].as_str().unwrap_or("").to_string()}</strong></div>
                                    <div class="card"><span>"Image"</span><strong>{analysis["image_id"].as_str().unwrap_or("-").to_string()}</strong></div>
                                    <div class="card"><span>"Error"</span><strong>{analysis["error_message"].as_str().unwrap_or("-").to_string()}</strong></div>
                                </div>
                            })}
                            {move || report.get().map(|report| {
                                let summary = report["summary"].clone();
                                let findings = report["findings"].as_array().cloned().unwrap_or_default();
                                let iocs = report["iocs"].as_array().cloned().unwrap_or_default();
                                let processes = report["process_tree"].as_array().cloned().unwrap_or_default();
                                view! {
                                    <div class="panel">
                                        <h3>"Findings"</h3>
                                        <p class="muted">{format!("events={} api_calls={} processes={} iocs={} findings={}", summary["event_count"], summary["api_call_count"], summary["process_count"], summary["ioc_count"], summary["finding_count"])}</p>
                                        <table>
                                            <thead><tr><th>"Rule"</th><th>"Title"</th><th>"Severity"</th><th>"Confidence"</th><th>"ATT&CK"</th><th>"Evidence"</th></tr></thead>
                                            <tbody>
                                                {findings.into_iter().map(|finding| view! {
                                                    <tr>
                                                        <td class="mono">{finding["rule_id"].as_str().unwrap_or("").to_string()}</td>
                                                        <td>{finding["title"].as_str().unwrap_or("").to_string()}</td>
                                                        <td>{finding["severity"].as_str().unwrap_or("").to_string()}</td>
                                                        <td>{finding["confidence"].to_string()}</td>
                                                        <td>{finding["attack_techniques"].as_array().map(|list| list.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default()}</td>
                                                        <td class="mono small">{finding["evidence"].as_array().map(|list| list.iter().filter_map(Value::as_str).take(3).collect::<Vec<_>>().join(", ")).unwrap_or_default()}</td>
                                                    </tr>
                                                }).collect_view()}
                                            </tbody>
                                        </table>
                                        <h3>"IOCs"</h3>
                                        <table>
                                            <thead><tr><th>"Type"</th><th>"Value"</th><th>"Source"</th><th>"Confidence"</th></tr></thead>
                                            <tbody>
                                                {iocs.into_iter().map(|ioc| view! {
                                                    <tr>
                                                        <td>{ioc["kind"].as_str().unwrap_or("").to_string()}</td>
                                                        <td class="mono small">{ioc["value"].as_str().unwrap_or("").to_string()}</td>
                                                        <td>{ioc["source"].as_str().unwrap_or("").to_string()}</td>
                                                        <td>{ioc["confidence"].to_string()}</td>
                                                    </tr>
                                                }).collect_view()}
                                            </tbody>
                                        </table>
                                        <h3>"Process tree"</h3>
                                        <table>
                                            <thead><tr><th>"ProcessGuid"</th><th>"PID"</th><th>"PPID"</th><th>"Name"</th><th>"Executable"</th><th>"Args"</th></tr></thead>
                                            <tbody>
                                                {processes.into_iter().map(|process| view! {
                                                    <tr>
                                                        <td class="mono small">{process["process_guid"].as_str().unwrap_or("").to_string()}</td>
                                                        <td>{process["pid"].to_string()}</td>
                                                        <td>{process["ppid"].to_string()}</td>
                                                        <td>{process["name"].as_str().unwrap_or("").to_string()}</td>
                                                        <td class="mono small">{process["exe"].as_str().unwrap_or("").to_string()}</td>
                                                        <td class="mono small">{process["args"].as_array().map(|list| list.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ")).unwrap_or_default()}</td>
                                                    </tr>
                                                }).collect_view()}
                                            </tbody>
                                        </table>
                                    </div>
                                }
                            })}
                            {move || network.get().map(|network| view! {
                                <div class="panel">
                                    <h3>"Network"</h3>
                                    <p class="muted">{format!("flows={} dns={} http={} tls={} truncated={}", network["flows"].as_array().map(Vec::len).unwrap_or(0), network["dns"].as_array().map(Vec::len).unwrap_or(0), network["http"].as_array().map(Vec::len).unwrap_or(0), network["tls"].as_array().map(Vec::len).unwrap_or(0), network["truncated"])}</p>
                                    <div class="grid2">
                                        <MiniTable title="DNS" rows=network["dns"].as_array().cloned().unwrap_or_default() columns=&[("query","Domain"),("qtype","Type"),("dst_ip","Dst")] />
                                        <MiniTable title="HTTP" rows=network["http"].as_array().cloned().unwrap_or_default() columns=&[("host","Host"),("method","Method"),("uri","URI")] />
                                        <MiniTable title="TLS SNI" rows=network["tls"].as_array().cloned().unwrap_or_default() columns=&[("sni","SNI"),("dst_ip","Dst")] />
                                        <MiniTable title="Flows" rows=network["flows"].as_array().cloned().unwrap_or_default() columns=&[("src_ip","Src"),("dst_ip","Dst"),("dst_port","Port"),("protocol","Proto")] />
                                    </div>
                                </div>
                            })}
                            <div class="panel">
                                <h3>"Timeline"</h3>
                                <table>
                                    <thead><tr><th>"Time"</th><th>"Source"</th><th>"Category"</th><th>"PID"</th><th>"ProcessGuid"</th><th>"Executable"</th><th>"Target"</th></tr></thead>
                                    <tbody>
                                        {move || events.get().into_iter().map(|event| view! {
                                            <tr>
                                                <td class="mono small">{event["timestamp"].as_str().unwrap_or("").to_string()}</td>
                                                <td>{event["source"].as_str().unwrap_or("").to_string()}</td>
                                                <td>{event["category"].as_str().unwrap_or("").to_string()}</td>
                                                <td>{event["pid"].to_string()}</td>
                                                <td class="mono small">{event["process_guid"].as_str().unwrap_or("").to_string()}</td>
                                                <td class="mono small">{event["exe"].as_str().unwrap_or("").to_string()}</td>
                                                <td class="mono small">{event["path"].as_str().unwrap_or("").to_string()}</td>
                                            </tr>
                                        }).collect_view()}
                                    </tbody>
                                </table>
                            </div>
                        </section>
                    }.into_any()
                }
            }}
        </main>
    }
}

#[component]
fn MiniTable(
    title: &'static str,
    rows: Vec<Value>,
    columns: &'static [(&'static str, &'static str)],
) -> impl IntoView {
    view! {
        <div>
            <h4>{title}</h4>
            <table>
                <thead><tr>{columns.iter().map(|(_, label)| view! { <th>{*label}</th> }).collect_view()}</tr></thead>
                <tbody>
                    {rows.into_iter().take(50).map(|row| view! {
                        <tr>
                            {columns.iter().map(|(key, _)| view! {
                                <td class="mono small">{row.get(*key).map(|value| value.as_str().map(str::to_string).unwrap_or_else(|| value.to_string())).unwrap_or_default()}</td>
                            }).collect_view()}
                        </tr>
                    }).collect_view()}
                </tbody>
            </table>
        </div>
    }
}

#[component]
fn SubmitPage<F>(key: RwSignal<String>, message: RwSignal<String>, on_created: F) -> impl IntoView
where
    F: Fn(String) + Copy + 'static,
{
    let file_input = NodeRef::<leptos::html::Input>::new();
    let profile = RwSignal::new("linux-debian-minimal".to_string());
    let network_mode = RwSignal::new("isolated".to_string());
    view! {
        <section>
            <h2>"Submit sample"</h2>
            <div class="form">
                <label>"File " <input type="file" node_ref=file_input /></label>
                <label>"Profile "
                    <select on:change=move |event| profile.set(event_target_value(&event))>
                        <option value="linux-debian-minimal">"linux-debian-minimal"</option>
                        <option value="windows-10-default">"windows-10-default"</option>
                    </select>
                </label>
                <label>"Network "
                    <select on:change=move |event| network_mode.set(event_target_value(&event))>
                        <option value="isolated">"isolated"</option>
                        <option value="simulated">"simulated"</option>
                    </select>
                </label>
                <button on:click=move |_| {
                    let api_key = key.get_untracked();
                    if api_key.is_empty() {
                        message.set("Enter an API key first".into());
                        return;
                    }
                    let Some(input) = file_input.get_untracked() else { message.set("Choose a file".into()); return; };
                    let Some(files) = input.files() else { message.set("Choose a file".into()); return; };
                    let Some(file) = files.get(0) else { message.set("Choose a file".into()); return; };
                    let filename = file.name();
                    let form = FormData::new().expect("form data");
                    form.append_with_blob_and_filename("file", &file, &filename).expect("append file");
                    match profile.get_untracked().as_str() {
                        "windows-10-default" => { let _ = form.append_with_str("profile", "windows-10-default"); }
                        _ => { let _ = form.append_with_str("profile", "linux-debian-minimal"); }
                    }
                    let _ = form.append_with_str("network_mode", &network_mode.get_untracked());
                    spawn_local(async move {
                        let response = Request::post(&api_url("/analyses"))
                            .header("Authorization", &format!("Bearer {api_key}"))
                            .body(form);
                        let response = match response {
                            Ok(request) => request.send().await,
                            Err(error) => { message.set(error.to_string()); return; }
                        };
                        match response {
                            Ok(response) => {
                                let status = response.status();
                                let text = response.text().await.unwrap_or_default();
                                if (200..300).contains(&status) {
                                    if let Ok(value) = serde_json::from_str::<Value>(&text)
                                        && let Some(id) = value["id"].as_str()
                                    {
                                        on_created(id.to_string());
                                        return;
                                    }
                                    message.set("Submitted".into());
                                } else {
                                    message.set(format!("HTTP {status}: {text}"));
                                }
                            }
                            Err(error) => message.set(error.to_string()),
                        }
                    });
                }>"Analyze"</button>
            </div>
        </section>
    }
}

#[wasm_bindgen::prelude::wasm_bindgen(start)]
pub fn start() {
    console_error_panic_hook::set_once();
    leptos::mount::mount_to_body(App);
}
