use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use rust_secure_chat::crypto::{generate_keypair, encrypt_message};
use rust_secure_chat::protocol::{ClientCommand, ServerResponse};
use std::error::Error;
use std::io;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let my_username = "alice"; // Change to "bob" for the second client
    let recipient_username = "bob";

    let (my_private_key, my_public_key) = generate_keypair();

    let mut stream = TcpStream::connect("127.0.0.1:8080").await?;
    let (mut reader, mut writer) = stream.into_split();

    // Register
    let register_cmd = ClientCommand::Register {
        username: my_username.to_string(),
        public_key: *my_public_key.as_bytes(),
    };
    let cmd_bytes = bincode::serialize(&register_cmd)?;
    writer.write_u32(cmd_bytes.len() as u32).await?;
    writer.write_all(&cmd_bytes).await?;

    println!("Registered as {}", my_username);

    // Listener task
    tokio::spawn(async move {
        loop {
            let len = match reader.read_u32().await {
                Ok(len) => len,
                Err(_) => {
                    println!("Server disconnected.");
                    break;
                }
            };
            let mut buf = vec![0; len as usize];
            if reader.read_exact(&mut buf).await.is_err() {
                break;
            }

            let response: ServerResponse = bincode::deserialize(&buf).unwrap();
            match response {
                ServerResponse::IncomingMessage { from, payload } => {
                    println!("\nReceived message from {}", from);
                    // To decrypt this, we need the sender's public key.
                    // This simple client doesn't request it yet.
                    // For now, we just print that a message was received.
                    println!("-> Encrypted payload received ({} bytes)", payload.len());
                }
                ServerResponse::Key { public_key: _ } => {
                    println!("Received public key for a user.");
                    // In a real app, you'd use this key to encrypt a message.
                }
                ServerResponse::RegisteredOk => {
                    println!("Registration confirmed by server.");
                }
                ServerResponse::Error(e) => {
                    println!("Server error: {}", e);
                }
            }
        }
    });

    // Sender task (simplified)
    println!("Press Enter to send a test message to {}", recipient_username);
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;

    // 1. Get recipient's public key
    let get_key_cmd = ClientCommand::GetKey { username: recipient_username.to_string() };
    let cmd_bytes = bincode::serialize(&get_key_cmd)?;
    writer.write_u32(cmd_bytes.len() as u32).await?;
    writer.write_all(&cmd_bytes).await?;
    
    // In this simple example, we don't wait for the key response.
    // We assume we have it. In a real app, you'd wait for the ServerResponse::Key.
    // Let's pretend we received it and this is Bob's public key (it's actually ours, just for demo)
    let bob_pk_bytes = *my_public_key.as_bytes(); // Placeholder
    let bob_public_key = x25519_dalek::PublicKey::from(bob_pk_bytes);

    // 2. Encrypt message
    let message = "Hello, Bob! This is a secret message.";
    let encrypted_payload = encrypt_message(&my_private_key, &bob_public_key, message.as_bytes());

    // 3. Relay message
    let relay_cmd = ClientCommand::RelayMessage {
        recipient: recipient_username.to_string(),
        payload: encrypted_payload,
    };
    let cmd_bytes = bincode::serialize(&relay_cmd)?;
    writer.write_u32(cmd_bytes.len() as u32).await?;
    writer.write_all(&cmd_bytes).await?;

    println!("Message sent to {}.", recipient_username);

    // Keep the client running to receive messages
    loop {
        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
    }
}
