use serde::Serialize;
use std::collections::BTreeMap;
use std::env;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const BODY_1K: &[u8] = &[b'x'; 1024];

#[derive(Default, Clone, Debug)]
struct TimingSample {
    seq: u64,
    status: u16,
    client_us: u64,
    route_us: u64,
    guard_us: u64,
    waf_us: u64,
    cache_us: u64,
    mesh_us: u64,
    egress_us: u64,
    upstream_us: u64,
    post_us: u64,
    gap_us: u64,
    server_total_us: u64,
    has_timing: bool,
}

#[derive(Serialize)]
struct LatencyStats {
    mean_us: f64,
    p50_us: u64,
    p90_us: u64,
    p95_us: u64,
    p99_us: u64,
    p999_us: u64,
    max_us: u64,
}

#[derive(Serialize)]
struct BenchSummary {
    label: String,
    concurrency: usize,
    duration_secs: f64,
    total_requests: u64,
    ok_200: u64,
    errors: u64,
    rps: f64,
    client_latency: LatencyStats,
    stages: BTreeMap<String, LatencyStats>,
}

fn summarize(vals: &mut [u64]) -> LatencyStats {
    if vals.is_empty() {
        return LatencyStats {
            mean_us: 0.0,
            p50_us: 0,
            p90_us: 0,
            p95_us: 0,
            p99_us: 0,
            p999_us: 0,
            max_us: 0,
        };
    }
    vals.sort_unstable();
    let n = vals.len();
    let sum: u128 = vals.iter().map(|&v| v as u128).sum();
    let pct = |p: f64| -> u64 {
        let idx = ((n as f64 * p).ceil() as usize).saturating_sub(1).min(n - 1);
        vals[idx]
    };
    LatencyStats {
        mean_us: sum as f64 / n as f64,
        p50_us: pct(0.50),
        p90_us: pct(0.90),
        p95_us: pct(0.95),
        p99_us: pct(0.99),
        p999_us: pct(0.999),
        max_us: vals[n - 1],
    }
}

async fn run_backend(listen: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    loop {
        let (stream, _) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        tokio::spawn(async move {
            let _ = handle_backend_conn(stream).await;
        });
    }
}

async fn handle_backend_conn(stream: TcpStream) -> std::io::Result<()> {
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::with_capacity(8192, rd);
    let mut line = String::with_capacity(256);

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let mut parts = line.split_whitespace();
        let _method = parts.next().unwrap_or("GET");
        let path = parts.next().unwrap_or("/fast").to_string();

        let mut content_len: usize = 0;
        let mut close_conn = false;
        loop {
            line.clear();
            let hn = reader.read_line(&mut line).await?;
            if hn == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let k_low = k.trim().to_ascii_lowercase();
                let v_trim = v.trim();
                if k_low == "content-length" {
                    content_len = v_trim.parse().unwrap_or(0);
                } else if k_low == "connection" && v_trim.eq_ignore_ascii_case("close") {
                    close_conn = true;
                }
            }
        }
        if content_len > 0 {
            let mut remaining = content_len;
            let mut sink = [0u8; 4096];
            while remaining > 0 {
                let to_read = remaining.min(sink.len());
                reader.read_exact(&mut sink[..to_read]).await?;
                remaining -= to_read;
            }
        }

        if path.starts_with("/slow") {
            let ms: u64 = path
                .trim_start_matches("/slow")
                .trim_end_matches("ms")
                .parse()
                .unwrap_or(20);
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }

        let cache_hdr = if path.starts_with("/cacheable") {
            "Cache-Control: public, max-age=300\r\n"
        } else {
            "Cache-Control: no-store\r\n"
        };
        let conn_hdr = if close_conn {
            "Connection: close\r\n"
        } else {
            "Connection: keep-alive\r\n"
        };
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{cache_hdr}{conn_hdr}Content-Length: {}\r\n\r\n",
            BODY_1K.len()
        );
        wr.write_all(header.as_bytes()).await?;
        wr.write_all(BODY_1K).await?;
        wr.flush().await?;
        if close_conn {
            break;
        }
    }
    Ok(())
}

fn apply_timing_stage(sample: &mut TimingSample, name: &str, us: u64) -> bool {
    match name {
        "route" => sample.route_us = us,
        "guard" => sample.guard_us = us,
        "waf" => sample.waf_us = us,
        "cache" => sample.cache_us = us,
        "mesh" => sample.mesh_us = us,
        "egress" => sample.egress_us = us,
        "upstream" => sample.upstream_us = us,
        "post" => sample.post_us = us,
        "total" => sample.server_total_us = us,
        _ => return false,
    }
    true
}

fn parse_timing_header(val: &str, sample: &mut TimingSample) {
    let mut found = false;

    if val.contains("dur=") {
        // Server-Timing format emitted by Exposure:
        //   route;dur=0.123, guard;dur=0.004, ..., total;dur=1.234   (dur in ms)
        for entry in val.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let mut segs = entry.split(';');
            let name = segs.next().unwrap_or("").trim();
            if name.is_empty() {
                continue;
            }
            for seg in segs {
                if let Some(v) = seg.trim().strip_prefix("dur=") {
                    if let Ok(ms) = v.trim().parse::<f64>() {
                        let us = (ms * 1000.0).round() as u64;
                        if apply_timing_stage(sample, name, us) {
                            found = true;
                        }
                    }
                }
            }
        }
    } else {
        // Legacy format: route=123;guard=4;... (microseconds)
        for part in val.split(';') {
            let part = part.trim();
            if let Some((k, v)) = part.split_once('=') {
                if let Ok(us) = v.trim().parse::<u64>() {
                    if apply_timing_stage(sample, k.trim(), us) {
                        found = true;
                    }
                }
            }
        }
    }

    if found {
        let sum = sample.route_us
            + sample.guard_us
            + sample.waf_us
            + sample.cache_us
            + sample.mesh_us
            + sample.egress_us
            + sample.upstream_us
            + sample.post_us;
        sample.gap_us = sample.server_total_us.saturating_sub(sum);
        sample.has_timing = true;
    }
}

async fn send_one_http1(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    req_bytes: &[u8],
    line_buf: &mut String,
    body_sink: &mut Vec<u8>,
) -> std::io::Result<(u16, TimingSample)> {
    writer.write_all(req_bytes).await?;
    writer.flush().await?;

    line_buf.clear();
    let n = reader.read_line(line_buf).await?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "connection closed",
        ));
    }
    let status: u16 = line_buf
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    let mut sample = TimingSample {
        status,
        ..Default::default()
    };

    loop {
        line_buf.clear();
        let hn = reader.read_line(line_buf).await?;
        if hn == 0 || line_buf == "\r\n" || line_buf == "\n" {
            break;
        }
        if let Some((k, v)) = line_buf.split_once(':') {
            let k_low = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_low == "content-length" {
                content_len = v_trim.parse().ok();
            } else if k_low == "transfer-encoding" && v_trim.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else if k_low == "server-timing" || k_low == "x-exposure-timing" {
                parse_timing_header(v_trim, &mut sample);
            }
        }
    }

    if let Some(len) = content_len {
        if body_sink.len() < len {
            body_sink.resize(len, 0);
        }
        reader.read_exact(&mut body_sink[..len]).await?;
    } else if is_chunked {
        loop {
            line_buf.clear();
            reader.read_line(line_buf).await?;
            let sz_hex = line_buf.trim().split(';').next().unwrap_or("0");
            let sz = usize::from_str_radix(sz_hex, 16).unwrap_or(0);
            if sz == 0 {
                line_buf.clear();
                let _ = reader.read_line(line_buf).await;
                break;
            }
            if body_sink.len() < sz + 2 {
                body_sink.resize(sz + 2, 0);
            }
            reader.read_exact(&mut body_sink[..sz + 2]).await?;
        }
    }

    Ok((status, sample))
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let mut serve_backend: Option<String> = None;
    let mut addr = "127.0.0.1:8080".to_string();
    let mut host = "bench.local".to_string();
    let mut path = "/fast".to_string();
    let mut method = "GET".to_string();
    let mut concurrency: usize = 64;
    let mut duration_secs: u64 = 8;
    let mut max_requests: Option<u64> = None;
    let mut warmup_secs: u64 = 2;
    let mut trace = false;
    let mut body_bytes: usize = 0;
    let mut label = "bench".to_string();
    let mut out_json: Option<String> = None;
    let mut out_csv: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--serve-backend" => {
                i += 1;
                serve_backend = args.get(i).cloned();
            }
            "--addr" => {
                i += 1;
                addr = args[i].clone();
            }
            "--host" => {
                i += 1;
                host = args[i].clone();
            }
            "--path" => {
                i += 1;
                path = args[i].clone();
            }
            "--method" => {
                i += 1;
                method = args[i].clone();
            }
            "--concurrency" => {
                i += 1;
                concurrency = args[i].parse().unwrap_or(64);
            }
            "--duration" => {
                i += 1;
                duration_secs = args[i].parse().unwrap_or(8);
            }
            "--requests" => {
                i += 1;
                max_requests = args[i].parse().ok();
            }
            "--warmup" => {
                i += 1;
                warmup_secs = args[i].parse().unwrap_or(2);
            }
            "--trace" => {
                trace = true;
            }
            "--body-bytes" => {
                i += 1;
                body_bytes = args[i].parse().unwrap_or(0);
            }
            "--label" => {
                i += 1;
                label = args[i].clone();
            }
            "--out-json" => {
                i += 1;
                out_json = args.get(i).cloned();
            }
            "--out-csv" => {
                i += 1;
                out_csv = args.get(i).cloned();
            }
            _ => {}
        }
        i += 1;
    }

    if let Some(listen) = serve_backend {
        if let Err(e) = run_backend(&listen).await {
            eprintln!("backend error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let mut req_str = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 Chrome/130.0\r\nConnection: keep-alive\r\n"
    );
    if trace {
        req_str.push_str("X-Exposure-Bench-Trace: 1\r\n");
    }
    let body_payload = if body_bytes > 0 {
        let mut s = String::with_capacity(body_bytes);
        let chunk = r#"{"user":"bench","msg":"normal_payload_for_waf_scan"}"#;
        while s.len() < body_bytes {
            s.push_str(chunk);
        }
        s.truncate(body_bytes);
        req_str.push_str("Content-Type: application/json\r\n");
        req_str.push_str(&format!("Content-Length: {}\r\n", s.len()));
        s
    } else {
        String::new()
    };
    req_str.push_str("\r\n");
    req_str.push_str(&body_payload);
    let req_bytes = Arc::new(req_str.into_bytes());

    let stop = Arc::new(AtomicBool::new(false));
    let recording = Arc::new(AtomicBool::new(warmup_secs == 0));
    let seq_counter = Arc::new(AtomicU64::new(0));
    let req_budget = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let addr = addr.clone();
        let req_bytes = Arc::clone(&req_bytes);
        let stop = Arc::clone(&stop);
        let recording = Arc::clone(&recording);
        let seq_counter = Arc::clone(&seq_counter);
        let req_budget = Arc::clone(&req_budget);

        handles.push(tokio::spawn(async move {
            let mut local_samples: Vec<TimingSample> = Vec::with_capacity(4096);
            let mut local_errors: u64 = 0;
            let mut line_buf = String::with_capacity(256);
            let mut body_sink = Vec::with_capacity(2048);

            let mut conn: Option<(
                BufReader<tokio::net::tcp::OwnedReadHalf>,
                tokio::net::tcp::OwnedWriteHalf,
            )> = None;

            while !stop.load(Ordering::Relaxed) {
                let is_rec = recording.load(Ordering::Relaxed);
                if let Some(limit) = max_requests {
                    if is_rec {
                        let prev = req_budget.fetch_add(1, Ordering::Relaxed);
                        if prev >= limit {
                            stop.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }

                if conn.is_none() {
                    match TcpStream::connect(&addr).await {
                        Ok(s) => {
                            let _ = s.set_nodelay(true);
                            let (rd, wr) = s.into_split();
                            conn = Some((BufReader::with_capacity(8192, rd), wr));
                        }
                        Err(_) => {
                            if is_rec {
                                local_errors += 1;
                            }
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            continue;
                        }
                    }
                }

                let t0 = Instant::now();
                let res = {
                    let (rd, wr) = conn.as_mut().unwrap();
                    send_one_http1(rd, wr, &req_bytes, &mut line_buf, &mut body_sink).await
                };
                let elapsed_us = t0.elapsed().as_micros() as u64;

                match res {
                    Ok((status, mut sample)) => {
                        if is_rec {
                            sample.seq = seq_counter.fetch_add(1, Ordering::Relaxed) + 1;
                            sample.client_us = elapsed_us;
                            if status != 200 {
                                local_errors += 1;
                            }
                            local_samples.push(sample);
                        }
                    }
                    Err(_) => {
                        conn = None;
                        if is_rec {
                            local_errors += 1;
                        }
                    }
                }
            }
            (local_samples, local_errors)
        }));
    }

    if warmup_secs > 0 {
        tokio::time::sleep(Duration::from_secs(warmup_secs)).await;
        recording.store(true, Ordering::Relaxed);
    }
    let measure_start = Instant::now();
    if max_requests.is_none() {
        tokio::time::sleep(Duration::from_secs(duration_secs)).await;
        stop.store(true, Ordering::Relaxed);
    }

    let mut all_samples: Vec<TimingSample> = Vec::new();
    let mut total_errors: u64 = 0;
    for h in handles {
        if let Ok((mut s, e)) = h.await {
            all_samples.append(&mut s);
            total_errors += e;
        }
    }
    let elapsed_secs = measure_start.elapsed().as_secs_f64();
    all_samples.sort_unstable_by_key(|s| s.seq);

    let ok_200 = all_samples.iter().filter(|s| s.status == 200).count() as u64;
    let total_requests = all_samples.len() as u64 + total_errors;
    let rps = if elapsed_secs > 0.0 {
        ok_200 as f64 / elapsed_secs
    } else {
        0.0
    };

    let mut client_vals: Vec<u64> = all_samples.iter().map(|s| s.client_us).collect();
    let client_latency = summarize(&mut client_vals);

    let mut stages = BTreeMap::new();
    let timed: Vec<&TimingSample> = all_samples.iter().filter(|s| s.has_timing).collect();
    if !timed.is_empty() {
        let extract = |f: fn(&TimingSample) -> u64| {
            let mut v: Vec<u64> = timed.iter().map(|s| f(s)).collect();
            summarize(&mut v)
        };
        stages.insert("route".into(), extract(|s| s.route_us));
        stages.insert("guard".into(), extract(|s| s.guard_us));
        stages.insert("waf".into(), extract(|s| s.waf_us));
        stages.insert("cache".into(), extract(|s| s.cache_us));
        stages.insert("mesh".into(), extract(|s| s.mesh_us));
        stages.insert("egress".into(), extract(|s| s.egress_us));
        stages.insert("upstream".into(), extract(|s| s.upstream_us));
        stages.insert("post".into(), extract(|s| s.post_us));
        stages.insert("gap".into(), extract(|s| s.gap_us));
        stages.insert("server_total".into(), extract(|s| s.server_total_us));
    }

    if let Some(csv_path) = out_csv {
        let f = File::create(csv_path).expect("create csv");
        let mut w = BufWriter::new(f);
        writeln!(
            w,
            "seq,status,client_us,route_us,guard_us,waf_us,cache_us,mesh_us,egress_us,upstream_us,post_us,gap_us,server_total_us"
        )
        .unwrap();
        for s in &all_samples {
            writeln!(
                w,
                "{},{},{},{},{},{},{},{},{},{},{},{},{}",
                s.seq,
                s.status,
                s.client_us,
                s.route_us,
                s.guard_us,
                s.waf_us,
                s.cache_us,
                s.mesh_us,
                s.egress_us,
                s.upstream_us,
                s.post_us,
                s.gap_us,
                s.server_total_us
            )
            .unwrap();
        }
    }

    let summary = BenchSummary {
        label,
        concurrency,
        duration_secs: elapsed_secs,
        total_requests,
        ok_200,
        errors: total_errors,
        rps,
        client_latency,
        stages,
    };
    let json_text = serde_json::to_string_pretty(&summary).unwrap();
    if let Some(json_path) = out_json {
        std::fs::write(json_path, &json_text).expect("write json");
    } else {
        println!("{json_text}");
    }
}
