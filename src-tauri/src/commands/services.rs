use super::{AppState, EphemeralForwardInfo, State};
use flip_core::session::SessionInputActor;
#[derive(serde::Deserialize, Copy, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Engine {
    Postgres,
    Mysql,
    Redis,
}

#[derive(serde::Deserialize, Copy, Clone, Default)]
#[serde(rename_all = "lowercase")]
enum View {
    #[default]
    Catalog,
    Status,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServicesDatabaseInput {
    session_id: String,
    rule_id: String,
    engine: Engine,
    #[serde(default)]
    view: View,
    username: String,
    database: String,
    password: String,
}

const UNAVAILABLE: &str =
    "SSH session or tunnel unavailable. Check ownership, protection and vault lock.";
impl ServicesDatabaseInput {
    fn statement(&self) -> &'static str {
        match (self.engine, self.view) {
            (Engine::Postgres, View::Catalog) => {
                "BEGIN READ ONLY; SELECT schemaname, tablename FROM pg_catalog.pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema') ORDER BY 1,2 LIMIT 100; ROLLBACK;"
            }
            (Engine::Postgres, View::Status) => {
                "BEGIN READ ONLY; SELECT datname, numbackends, xact_commit, xact_rollback, deadlocks FROM pg_catalog.pg_stat_database WHERE datname = pg_catalog.current_database(); ROLLBACK;"
            }
            (Engine::Mysql, View::Catalog) => {
                "START TRANSACTION READ ONLY; SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM information_schema.tables WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME LIMIT 100; ROLLBACK;"
            }
            (Engine::Mysql, View::Status) => {
                "START TRANSACTION READ ONLY; SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected','Threads_running','Uptime','Slow_queries','Aborted_connects'); ROLLBACK;"
            }
            (Engine::Redis, View::Catalog) => "INFO keyspace",
            (Engine::Redis, View::Status) => "INFO memory",
        }
    }
}

#[cfg(unix)]
fn validate(req: &ServicesDatabaseInput) -> Result<(), String> {
    // psql treats dbname as a connection string if it contains '=' or a URI.
    let label = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && !s.starts_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    };
    let valid = if req.engine == Engine::Redis {
        req.database.is_empty()
            && (req.username.is_empty() || (label(&req.username) && !req.password.is_empty()))
    } else {
        label(&req.database) && label(&req.username)
    };
    if !valid || req.password.len() > 1024 || req.password.chars().any(char::is_control) {
        return Err("Invalid database name, username or password format".into());
    }
    Ok(())
}

fn checked_tunnel(
    req: &ServicesDatabaseInput,
    owner: &str,
    state: &AppState,
) -> Result<EphemeralForwardInfo, String> {
    let id = &req.session_id;
    let info = state.sessions.get_session(id).map_err(|_| UNAVAILABLE)?;
    if !state.store.vault_status().unlocked
        || info.private_mode
        || info.owner_window.as_deref() != Some(owner)
        || state
            .sessions
            .check_input_protection(id, SessionInputActor::AutomatedGui)
            .is_err()
    {
        return Err(UNAVAILABLE.into());
    }
    let (_, epoch, host) = state
        .sessions
        .get_ssh_handle_with_epoch(id)
        .ok_or(UNAVAILABLE)?;
    state
        .pf
        .list_ephemeral_forwards_for_session(id)
        .into_iter()
        .find(|f| {
            f.rule_id == req.rule_id
                && f.ssh_conn_epoch == epoch
                && host.is_some()
                && f.host_id == host
                && f.local_port > 0
                && matches!(f.remote_host.as_str(), "127.0.0.1" | "::1")
        })
        .ok_or_else(|| UNAVAILABLE.into())
}

#[cfg(unix)]
mod local {
    use super::*;
    use crate::commands::{new_uuid_v7, redact_text};
    use std::io::{Seek, Write};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, copy_bidirectional};
    use tokio::net::{TcpStream, UnixListener};
    use tokio::process::Command;

    const DB_ERROR: &str =
        "Could not inspect database. Check client version, tunnel, login and read privileges.";

    pub(super) fn executable(engine: Engine) -> Result<PathBuf, String> {
        let name = match engine {
            Engine::Mysql => "mysql",
            Engine::Postgres => "psql",
            Engine::Redis => "redis-cli",
        };
        [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/opt/homebrew/opt/libpq/bin",
            "/usr/local/opt/libpq/bin",
            "/opt/homebrew/opt/mysql-client/bin",
            "/usr/local/opt/mysql-client/bin",
            "/Applications/Postgres.app/Contents/Versions/latest/bin",
            "/opt/anaconda3/bin",
        ]
        .into_iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            format!("Local {name} client not found. Install it before inspecting this database.")
        })
    }

    // The tunnel might close and its local TCP port be reused. Connect first, revalidate
    // ownership, then give the local CLI a private socket relaying only that connection.
    struct ClientDir(PathBuf);

    impl ClientDir {
        fn create() -> std::io::Result<Self> {
            let dir = Path::new("/tmp").join(format!("flip-db-{}", new_uuid_v7()));
            std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
            Ok(Self(dir))
        }

        fn input(&self, req: &ServicesDatabaseInput) -> std::io::Result<std::fs::File> {
            // libpq requires a regular 0600 pgpass file. Unlink it *before* writing
            // anything. No credentials in argv, environment or named files.
            let path = self.0.join("input");
            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            std::fs::remove_file(path)?;
            let escaped = req.password.replace('\\', "\\\\");
            match req.engine {
                Engine::Postgres => writeln!(file, "*:*:*:*:{}", escaped.replace(':', "\\:"))?,
                Engine::Mysql => writeln!(
                    file,
                    "[client]\npassword=\"{}\"",
                    escaped.replace('"', "\\\"")
                )?,
                Engine::Redis => writeln!(file, "{}", req.password)?,
            }
            file.rewind()?;
            Ok(file)
        }

        fn command(
            &self,
            exe: &Path,
            req: &ServicesDatabaseInput,
            socket: &Path,
        ) -> std::io::Result<Command> {
            let mut cmd = Command::new(exe);
            cmd.env_clear()
                .env("HOME", &self.0)
                .env("LC_ALL", "C")
                .current_dir(&self.0)
                .stdin(self.input(req)?)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            match req.engine {
                Engine::Postgres => {
                    cmd.env("PGPASSFILE", "/dev/stdin")
                        .args([
                            "-X",
                            "-w",
                            "-A",
                            "-q",
                            "-P",
                            "pager=off",
                            "-v",
                            "ON_ERROR_STOP=1",
                            "--port=5432",
                            "-h",
                        ])
                        .arg(&self.0)
                        .args([
                            "-U",
                            &req.username,
                            "-d",
                            &req.database,
                            "-c",
                            req.statement(),
                        ]);
                }
                Engine::Mysql => {
                    cmd.env("MYSQL_TEST_LOGIN_FILE", self.0.join("disabled"))
                        .args([
                            "--defaults-file=/dev/stdin",
                            "--local-infile=0",
                            "--skip-reconnect",
                            "--batch",
                            "--protocol=SOCKET",
                            "--socket",
                        ])
                        .arg(socket)
                        .args([
                            "--user",
                            &req.username,
                            "--database",
                            &req.database,
                            "--execute",
                            req.statement(),
                        ]);
                }
                Engine::Redis => {
                    cmd.args(["--raw", "-e", "-s"]).arg(socket);
                    if !req.username.is_empty() {
                        cmd.args(["--user", &req.username]);
                    }
                    if !req.password.is_empty() {
                        cmd.arg("--askpass");
                    }
                    cmd.args(req.statement().split_ascii_whitespace());
                }
            }
            Ok(cmd)
        }
    }

    impl Drop for ClientDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub(super) async fn query(
        req: &ServicesDatabaseInput,
        exe: &Path,
        mut tunnel: TcpStream,
    ) -> Result<String, String> {
        let dir = ClientDir::create().map_err(|_| DB_ERROR)?;
        let socket = dir.0.join(".s.PGSQL.5432");
        let listener = UnixListener::bind(&socket).map_err(|_| DB_ERROR)?;
        let mut cmd = dir.command(exe, req, &socket).map_err(|_| DB_ERROR)?;
        let mut child = cmd.spawn().map_err(|_| DB_ERROR)?;
        let read = async {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut out = child.stdout.take().ok_or(DB_ERROR)?.take(65537);
            let mut err = child.stderr.take().ok_or(DB_ERROR)?.take(4097);
            tokio::try_join!(out.read_to_end(&mut stdout), err.read_to_end(&mut stderr))
                .map_err(|_| DB_ERROR)?;
            if stdout.len() > 65536
                || stderr.len() > 4096
                || (req.engine == Engine::Redis && !stderr.is_empty())
                || !child.wait().await.map_err(|_| DB_ERROR)?.success()
            {
                return Err(DB_ERROR.to_string());
            }
            let text = String::from_utf8_lossy(&stdout);
            Ok(redact_text(text.trim_end(), &[&req.password]).redacted_text)
        };
        let relay = async {
            let (mut client, _) = listener.accept().await?;
            copy_bidirectional(&mut client, &mut tunnel).await
        };
        tokio::pin!(read);
        tokio::select! {
            result = &mut read => result,
            done = relay => { done.map_err(|_| DB_ERROR)?; read.await }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        use tokio::io::AsyncWriteExt;

        fn request(engine: Engine) -> ServicesDatabaseInput {
            ServicesDatabaseInput {
                session_id: "s".into(),
                rule_id: "r".into(),
                engine,
                view: View::Catalog,
                username: "viewer".into(),
                database: if engine == Engine::Redis {
                    String::new()
                } else {
                    "shop".into()
                },
                password: "fixture-secret".into(),
            }
        }

        #[test]
        fn database_rejects_options_urls_and_config_injection() {
            let mut req = request(Engine::Postgres);
            for invalid in [
                "",
                "--file",
                "host=elsewhere",
                "postgres://remote/db",
                "db; DROP",
                "a\nb",
            ] {
                req.database = invalid.into();
                assert!(validate(&req).is_err());
            }
            let mut req = request(Engine::Mysql);
            req.username = "--help".into();
            assert!(validate(&req).is_err());
            req.username = "reader".into();
            req.password = "secret\ninit-command=SELECT".into();
            assert!(validate(&req).is_err());
        }

        #[test]
        fn clients_are_read_only_and_passwords_never_appear_in_args_env_or_named_files() {
            let dir = ClientDir::create().unwrap();
            let socket = dir.0.join("sock");
            for engine in [Engine::Postgres, Engine::Mysql, Engine::Redis] {
                let mut req = request(engine);
                req.password = "X:\\\"' #".into();
                assert!(validate(&req).is_ok());
                let cmd = dir.command(Path::new("/bin/test"), &req, &socket).unwrap();
                let args = cmd
                    .as_std()
                    .get_args()
                    .map(|s| s.to_str().unwrap())
                    .collect::<Vec<_>>();
                assert!(args.iter().all(|a| !a.contains(&req.password)));
                assert!(
                    cmd.as_std().get_envs().all(|(_, v)| !v
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .contains(&req.password))
                );
                if engine == Engine::Redis {
                    assert!(args.ends_with(&["--askpass", "INFO", "keyspace"]));
                } else {
                    let query = args.last().unwrap();
                    assert!(
                        query.contains("READ ONLY; SELECT")
                            && query.ends_with("LIMIT 100; ROLLBACK;")
                    );
                }
                req.view = View::Status;
                let status = dir.command(Path::new("/bin/test"), &req, &socket).unwrap();
                let fixed = status.as_std().get_args().last().unwrap().to_str().unwrap();
                match engine {
                    Engine::Postgres => assert!(
                        fixed.contains("READ ONLY; SELECT") && fixed.contains("pg_stat_database")
                    ),
                    Engine::Mysql => assert!(fixed.contains("READ ONLY; SHOW GLOBAL STATUS")),
                    Engine::Redis => assert_eq!(fixed, "memory"),
                }
                let mut file = dir.input(&req).unwrap();
                assert_eq!(file.metadata().unwrap().nlink(), 0);
                assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
                let mut input = String::new();
                file.read_to_string(&mut input).unwrap();
                match engine {
                    Engine::Postgres => assert_eq!(input, "*:*:*:*:X\\:\\\\\"' #\n"),
                    Engine::Mysql => assert_eq!(input, "[client]\npassword=\"X:\\\\\\\"' #\"\n"),
                    Engine::Redis => assert_eq!(input, "X:\\\"' #\n"),
                }
            }
        }

        #[tokio::test]
        async fn installed_redis_client_can_only_send_auth_and_info_over_private_relay() {
            let Ok(exe) = executable(Engine::Redis) else {
                return;
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stream = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let fake = async {
                for (command, response) in [
                    (
                        "*3\r\n$4\r\nAUTH\r\n$6\r\nviewer\r\n$14\r\nfixture-secret\r\n",
                        "+OK\r\n",
                    ),
                    (
                        "*2\r\n$4\r\nINFO\r\n$8\r\nkeyspace\r\n",
                        "$14\r\nfixture-secret\r\n",
                    ),
                ] {
                    let mut buf = vec![0; command.len()];
                    peer.read_exact(&mut buf).await.unwrap();
                    assert_eq!(
                        String::from_utf8(buf).unwrap().to_ascii_lowercase(),
                        command.to_ascii_lowercase()
                    );
                    peer.write_all(response.as_bytes()).await.unwrap();
                }
            };
            let req = request(Engine::Redis);
            let run = async { tokio::join!(query(&req, &exe, stream), fake) };
            let (text, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), run)
                .await
                .unwrap();
            assert_eq!(text.unwrap(), "[REDACTED:SECRET]");
        }
    }
}
#[tauri::command]
pub async fn services_database(
    req: ServicesDatabaseInput,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<String, String> {
    #[cfg(not(unix))]
    {
        checked_tunnel(&req, window.label(), &state)?;
        if !req.password.is_empty() || !req.username.is_empty() || !req.database.is_empty() {
            return Err(
                "Use the read-only query in your own database client on this platform.".into(),
            );
        }
        Ok(req.statement().to_owned())
    }
    #[cfg(unix)]
    {
        use tokio::net::TcpStream;
        validate(&req)?;
        let run = async {
            let info = checked_tunnel(&req, window.label(), &state)?;
            let exe = local::executable(req.engine)?;
            let tunnel = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, info.local_port))
                .await
                .map_err(|_| UNAVAILABLE)?;
            if checked_tunnel(&req, window.label(), &state)?.local_port != info.local_port {
                return Err(UNAVAILABLE.into());
            }
            let text = local::query(&req, &exe, tunnel).await?;
            checked_tunnel(&req, window.label(), &state)?;
            Ok(text)
        };
        tokio::time::timeout(std::time::Duration::from_secs(12), run)
            .await
            .map_err(|_| "Database inspection timed out")?
    }
}
