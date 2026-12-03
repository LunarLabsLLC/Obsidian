use s7_wasm::client::{Login, Signup};

fn post(base: &str, path: &str, body: Vec<u8>) -> Vec<u8> {
    let mut response = ureq::post(&format!("{base}{path}"))
        .header("content-type", "application/cbor")
        .send(&body[..])
        .unwrap_or_else(|error| panic!("{path}: {error}"));
    response
        .body_mut()
        .read_to_vec()
        .unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("signup") => {
            let (base, password, profile) = (&args[2], &args[3], &args[4]);
            let (signup, body) = Signup::start(password, profile).unwrap();
            let started = post(base, "/v1/auth/opaque/register/start", body);
            let done = signup.finish(&started).unwrap();
            post(base, "/v1/auth/opaque/register/finish", done.finish_body);
            println!(
                "{{\"side\":\"native\",\"account\":\"{}\",\"secret_key\":\"{}\",\"root_fingerprint\":\"{}\"}}",
                done.account, done.secret_key, done.root_fingerprint
            );
        }
        Some("login") => {
            let (base, account, secret_key, password) = (&args[2], &args[3], &args[4], &args[5]);
            let (login, body) = Login::start(account, secret_key, password).unwrap();
            let started = post(base, "/v1/auth/opaque/login/start", body);
            let (opener, body) = login.finish(&started).unwrap();
            let finished = post(base, "/v1/auth/opaque/login/finish", body);
            println!(
                "{{\"side\":\"native\",\"account\":\"{account}\",\"root_fingerprint\":\"{}\"}}",
                opener.open(&finished).unwrap()
            );
        }
        _ => {
            eprintln!(
                "usage: s7-native signup <base> <password> <profile> | login <base> <account> <secret-key> <password>"
            );
            std::process::exit(2);
        }
    }
}
