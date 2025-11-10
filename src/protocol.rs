use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize, Debug)]
pub enum ClientCommand {
    Register {
        username: String,
        public_key: [u8; 32],
    },
    GetKey {
        username: String,
    },
    RelayMessage {
        recipient: String,
        payload: Vec<u8>,
    },
}

#[derive(Serialize, Deserialize, Debug)]
pub enum ServerResponse {
    RegisteredOk,
    Key {
        public_key: [u8; 32],
    },
    Error(String),
    IncomingMessage {
        from: String,
        payload: Vec<u8>,
    },
}
