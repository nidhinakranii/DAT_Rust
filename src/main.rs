use alith::data::crypto::{DecodeRsaPublicKey, Pkcs1v15Encrypt, RsaPublicKey, encrypt};
use alith::data::storage::{DataStorage, PinataIPFS, UploadOptions};
use alith::lazai::{Client, ProofRequest, U256};
use reqwest;
use dotenvy::dotenv;
use std::env;

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    dotenv().ok();
    let client = Client::new_default()?;
    let ipfs = PinataIPFS::default();

    // 1. Prepare your privacy data and encrypt it
    let data_file_name = "your_encrypted_data.txt";
    let privacy_data = "My blood type is O+, I live in NYC";
    let encryption_seed = "Sign to retrieve your encryption key";
    let password = client
        .wallet
        .sign_message_hex(encryption_seed.as_bytes())
        .await?;
    let encrypted_data = encrypt(privacy_data, password.clone())?;

    // 2. Upload the privacy data to IPFS and get the shared url
    let token = env::var("IPFS_JWT")?;
    
    // Build upload options without the problematic accept_duplicates method
    let upload_options = UploadOptions::builder()
        .data(encrypted_data.clone())
        .name(data_file_name.to_string())
        .token(token.clone())
        .build();
    
    let result = ipfs.upload(upload_options).await;

    let file_meta = match result {
        Ok(meta) => {
            println!("Upload successful!");
            println!("File ID: {:?}", meta.id);
            println!("File name: {}", meta.name);
            println!("File size: {}", meta.size);
            meta
        },
        Err(e) => {
            println!("Upload failed with error: {:#?}", e);
            
            // Try alternative approach with manual Pinata API call
            println!("Attempting direct Pinata API upload...");
            let url = upload_to_pinata_direct(&encrypted_data, data_file_name, &token).await?;
            println!("Direct upload successful - URL: {}", url);
            
            // Continue with the direct URL
            return continue_with_url(client, url, encryption_seed, password).await;
        }
    };

    let url = match ipfs.get_share_link(token, file_meta.id).await {
        Ok(url) => {
            println!("Share link obtained: {}", url);
            url
        },
        Err(e) => {
            println!("Failed to get share link: {:#?}", e);
            return Err(e.into());
        }
    };

    continue_with_url(client, url, &encryption_seed, password).await
}

// Helper function for direct Pinata API upload - returns just the URL
async fn upload_to_pinata_direct(
    data: &[u8], 
    filename: &str, 
    jwt_token: &str
) -> Result<String, anyhow::Error> {
    use serde_json::json;
    
    let client = reqwest::Client::new();
    
    // Create multipart form
    let form = reqwest::multipart::Form::new()
        .part(
            "file", 
            reqwest::multipart::Part::bytes(data.to_vec())
                .file_name(filename.to_string())
                .mime_str("application/octet-stream")?
        )
        .text("pinataMetadata", json!({
            "name": filename
        }).to_string())
        .text("pinataOptions", json!({
            "cidVersion": 1
        }).to_string());

    let response = client
        .post("https://api.pinata.cloud/pinning/pinFileToIPFS")
        .header("Authorization", format!("Bearer {}", jwt_token))
        .multipart(form)
        .send()
        .await?;

    if !response.status().is_success() {
        let error_text = response.text().await?;
        return Err(anyhow::anyhow!("Pinata upload failed: {}", error_text));
    }

    let response_json: serde_json::Value = response.json().await?;
    let ipfs_hash = response_json["IpfsHash"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("No IpfsHash in response"))?;
    
    let gateway_url = format!("https://gateway.pinata.cloud/ipfs/{}", ipfs_hash);
    
    Ok(gateway_url)
}

// Helper function to continue with the rest of the process
async fn continue_with_url(
    client: Client, 
    url: String, 
    encryption_seed: &str, 
    password: String
) -> Result<(), anyhow::Error> {
    // 3. Upload the privacy url to LazAI
    let mut file_id = client.get_file_id_by_url(url.as_str()).await?;
    if file_id.is_zero() {
        file_id = client.add_file(url.as_str()).await?;
        println!("Added new file with ID: {}", file_id);
    } else {
        println!("Using existing file ID: {}", file_id);
    }

    // 4. Request proof in the verified computing node
    println!("Requesting proof...");
    client.request_proof(file_id, U256::from(100)).await?;
    
    let job_ids = client.file_job_ids(file_id).await?;
    let job_id = job_ids.last().cloned()
        .ok_or_else(|| anyhow::anyhow!("No job ID found for file"))?;
    println!("Job ID: {}", job_id);
    
    let job = client.get_job(job_id).await?;
    let node_info = client.get_node(job.nodeAddress).await?
        .ok_or_else(|| anyhow::anyhow!("Node not found"))?;
    let node_url = node_info.url;
    let pub_key = node_info.publicKey;
    let pub_key = RsaPublicKey::from_pkcs1_pem(&pub_key)?;
    let mut rng = rand::thread_rng();
    let encryption_key = pub_key.encrypt(&mut rng, Pkcs1v15Encrypt, password.as_bytes())?;
    let encryption_key = hex::encode(encryption_key);

    println!("Sending proof request to node: {}", node_url);
    let response = reqwest::Client::new()
        .post(format!("{}/proof", node_url))
        .json(
            &ProofRequest::builder()
                .job_id(job_id.to())
                .file_id(file_id.to())
                .file_url(url)
                .encryption_key(encryption_key)
                .encryption_seed(encryption_seed.to_string())
                .build(),
        )
        .send()
        .await?;

    let status = response.status();
    if status.is_success() {
        println!("Proof request sent successfully");
        let response_text = response.text().await.unwrap_or_default();
        if !response_text.is_empty() {
            println!("Response: {}", response_text);
        }
    } else {
        let error_text = response.text().await.unwrap_or_default();
        println!("Failed to send proof request: {:?}", status);
        if !error_text.is_empty() {
            println!("Error response: {}", error_text);
        }
        return Err(anyhow::anyhow!("Proof request failed with status: {}", status));
    }

    // 5. Request DAT reward
    println!("Requesting reward...");
    client.request_reward(file_id, None).await?;
    println!("Reward requested successfully for file id {}", file_id);
    
    Ok(())
}