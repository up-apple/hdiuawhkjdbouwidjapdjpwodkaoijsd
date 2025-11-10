use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use x25519_dalek::PublicKey;
use rust_secure_chat::protocol::{ClientCommand, ServerResponse};
use tokio::sync::{Mutex, mpsc};

type KeyDb = Arc<Mutex<HashMap<String, PublicKey>>>;
type ConnectionDb = Arc<Mutex<HashMap<String, mpsc::Sender<ServerResponse>>>>;

#[tokio::main]
async fn main() {
    let key_db = Arc::new(Mutex::new(HashMap::new()));
    let connection_db = Arc::new(Mutex::new(HashMap::new()));
    let listener = TcpListener::bind("0.0.0.0:8080").await.unwrap();
    println!("Server listening on 0.0.0.0:8080");

    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let key_db = key_db.clone();
        let connection_db = connection_db.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, key_db, connection_db).await {
                println!("Connection error: {}", e);
            }
        });
    }
}

async fn handle_connection(stream: TcpStream, key_db: KeyDb, connection_db: ConnectionDb) -> io::Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<ServerResponse>(10);
    let mut username: Option<String> = None;

    // Writer task
    tokio::spawn(async move {
        while let Some(response) = rx.recv().await {
            let response_bytes = bincode::serialize(&response).unwrap();
            if writer.write_u32(response_bytes.len() as u32).await.is_err() {
                break;
            }
            if writer.write_all(&response_bytes).await.is_err() {
                break;
            }
        }
    });

    // Reader task
    loop {
        let len = match reader.read_u32().await {
            Ok(len) => len,
            Err(_) => break, // Connection closed
        };
        let mut buf = vec![0; len as usize];
        reader.read_exact(&mut buf).await?;

        let command: ClientCommand = bincode::deserialize(&buf).unwrap();

        match command {
            ClientCommand::Register { username: u, public_key } => {
                println!("Registering user: {}", u);
                let mut keys = key_db.lock().await;
                keys.insert(u.clone(), PublicKey::from(public_key));
                
                let mut connections = connection_db.lock().await;
                connections.insert(u.clone(), tx.clone());
                
                username = Some(u);
                tx.send(ServerResponse::RegisteredOk).await.unwrap();
            }
            ClientCommand::GetKey { username: u } => {
                let keys = key_db.lock().await;
                if let Some(pk) = keys.get(&u) {
                    tx.send(ServerResponse::Key { public_key: *pk.as_bytes() }).await.unwrap();
                } else {
                    tx.send(ServerResponse::Error("User not found".to_string())).await.unwrap();
                }
            }
            ClientCommand::RelayMessage { recipient, payload } => {
                let connections = connection_db.lock().await;
                if let Some(recipient_tx) = connections.get(&recipient) {
                    let sender_username = username.as_deref().unwrap_or("unknown");
                    let msg = ServerResponse::IncomingMessage { from: sender_username.to_string(), payload };
                    if recipient_tx.send(msg).await.is_err() {
                        // Recipient disconnected
                        tx.send(ServerResponse::Error("Recipient disconnected".to_string())).await.unwrap();
                    }
                } else {
                    tx.send(ServerResponse::Error("Recipient not connected".to_string())).await.unwrap();
                }
            }
        }
    }

    if let Some(u) = username {
        println!("User {} disconnected.", u);
        connection_db.lock().await.remove(&u);
    }
    Ok(())
}