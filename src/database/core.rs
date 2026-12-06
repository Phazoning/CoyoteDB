use tpm::core::TPM;
use crate::crypto::CryptoEngine;
use std::env;
use std::fs;
use std::path::Path;

struct DatabaseConfig {
    DatabasePath: String,
    Tables: String,
    KeysPath: String,
    DatabaseKeys: map::Map<String, Buffer>,
    CryptoEngine: CryptoEngine,
    tpm: TPM,
}

impl DatabaseConfig {
    pub fn new() -> Self {
        DatabaseConfig {
            
        }
    }

    pub fn new_from_env() -> Result<Self, CustomError> {
        

        match dotenvy::dotenv() {
            Ok(_) => (),

            Err(e) => {
                return Err(CustomError::new(
                    "Failed to load .env file",
                    Some(Box::new(e)),
                ))
            }
        } 
        
        let db_path = match env::var("DATABASE_PATH") {
            Ok(path) => path + "/Coyote",
            Err(_) => {
                println!("DATABASE_PATH not set in .env file, using default path");
                "/Coyote/"
            }
        };

        let db_keys_path = match env::var("DATABASE_KEYS_PATH") {
            Ok(path) => path,
            Err(_) => {
                println!("DATABASE_KEYS_PATH not set in .env file, using default path");
                "/Coyote/.keyFile"
            }
        };

        let TPM_path = match env::var("TPM") {
            Ok(path) => path,
            Err(_) => {
                println!("TPM not set in .env file, using default condiguration");
                "no_path".to_string();
            }
        };

        let tables_path = db_path.clone() + "/tables";

        //checks if the database folder exists. If not, and the path is valid, it creates it, else it returns an error
        match Path::new(&db_path).exists() {
            true => (),
            false => {
                let path_generic = &db_path[0..db_path.len() - 7];

                match Path::new(path_generic).exists() {
                    true => (
                        DatabaseConfig::make_database_folder(db_path.clone()).map_err(|e| {
                            let error = CustomError::new(
                                "Failed to create database folder",
                                Some(Box::new(e)),
                            );

                            return Err(error)
                        })?
                    ),
                    false => {
                        return Err(CustomError::new(
                            "Database path does not exist",
                            None,
                        ))
                    }
                }
            }
        }

        //checks if there is a database keys file, if not it creates one
        match Path::new(&db_keys_path).exists() {
            true => (),
            false => {
                println!("Database keys file does not exist, creating a new one");
                Self::make_database_keys_file(db_keys_path.clone())?;
            }
        }

        //If the tables folder does not exist, it creates it
        match Path::new(&tables_path).exists() {
            true => (),
            false => {
                println!("Database tables folder does not exist, creating a new one");
                Self::make_database_tables_folder(tables_path.clone())?;
            }
        }

        let mut ret = DatabaseConfig {
            database_path: db_path,
            tables: tables_path,
            keys_path: db_keys_path,
            crypto_engine: CryptoEngine::new()?,
        };

        ret.load_keys_from_references()?.map_err(|e| {
            let error = CustomError::new(
                "Failed to load keys from references",
                Some(Box::new(e)),
            );

            return Err(error)
        });

        return Ok(ret);
    }

    fn load_database_keys(&self) -> map::Map<String, Buffer> {
        let ret: map::Map<String, Buffer> = map::Map::new();

        let keyfile = match fs::read(&self.keys_path) {
            Ok(contents) => contents,
            Err(_) => {}
        };

        while keyfile.len() > 0 {
            let name_len = u16::from_be_bytes([keyfile[0], keyfile[1]]) as usize;
            let name = String::from_utf8_lossy(&keyfile[2..2 + name_len]).to_string();

            keyfile.drain(0..2 + name_len);

            let key_len = u16::from_be_bytes([keyfile[0], keyfile[1]]) as usize;
            let key = keyfile[2..2 + key_len].to_vec();

            keyfile.drain(0..2 + key_len);

            ret.insert(name, Buffer::from_vec(key.to_vec()));   
        }

        return ret; 
    }

    fn make_database_keys_file(path: string) -> Result<(), CustomError> {
        match File::create(path + ".keyFile") {
            Ok() => (),
            Err(e) => {
                return Err(CustomError::new(
                    "Failed to create database keys file",
                    Some(Box::new(e)),
                ))  
            }
        }
    }

    fn make_database_tables_folder(path: string) -> Result<(), CustomError> {
        match fs::create_dir_all(path) {
            Ok(_) => (),
            Err(e) => {
                return Err(CustomError::new(
                    "Failed to create database tables folder",
                    Some(Box::new(e)),
                ))  
            }
        }
    }

    fn load_keys_from_references(&self) -> Result<(), CustomError> {

        let database_keys = self.load_database_keys();

        for (key, value) in &mut database_keys {
            let loaded_key = match self.tpm.unseal(value.get_self_buffer()) {
                Ok(loaded) => loaded,
                Err(e) => {
                    CustomError::new(
                        "Failed to unseal key from TPM",
                        Some(Box::new(e)),
                    )
                }
            };
            self.database_keys[key] = Buffer::from_vec(loaded_key);
        }
        Ok()
    }

    pub fn add_key(&mut self, name: String, key: Buffer) -> Result<(), CustomError> {
        
        self.database_keys.insert(name.clone(), Buffer::from_vec(sealed_key));

        let mut keyfile = match fs::OpenOptions::new()
            .write(true)
            .append(true)
            .open(&self.keys_path) {
                Ok(file) => file,
                Err(e) => {
                    return Err(CustomError::new(
                        "Failed to open database keys file for writing",
                        Some(Box::new(e)),
                    ))
                }
            };

        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len() as u16;
        let key_bytes = sealed_key;
        let key_len = key_bytes.len() as u16;

        keyfile.write_all(&name_len.to_be_bytes())?;
        keyfile.write_all(name_bytes)?;
        keyfile.write_all(&key_len.to_be_bytes())?;
        keyfile.write_all(&key_bytes)?;

        self.load_keys_from_references()
    }

    pub fn remove_key(&mut self, name: String) -> Result<(), CustomError> {
        
        let keyfile = match fs::read(&self.keys_path) {
            Ok(contents) => contents,
            Err(_) => {}
        };

        let mut index = 0;
        let mut lesser_index = 0;

        while keyfile.len() > 0 {
            let name_len = u16::from_be_bytes([keyfile[0], keyfile[1]]) as usize;
            let name = String::from_utf8_lossy(&keyfile[2..2 + name_len]).to_string();

            index += 2 + name_len;

            let key_len = u16::from_be_bytes([keyfile[0], keyfile[1]]) as usize;
            let key = keyfile[2..2 + key_len].to_vec();

            index += key_len + 2;

            if name == name_to_remove {
                keyfile.drain(lesser_index..index);
                break;
            }

            lesser_index += 2 + name_len;
            lesser_index += key_len + 2;
        }

        let mut keyfile_writer = match fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&self.keys_path) {
                Ok(file) => file,
                Err(e) => {
                    return Err(CustomError::new(
                        "Failed to open database keys file for writing",
                        Some(Box::new(e)),
                    ))
                }
            };

        keyfile_writer.write_all(&keyfile)?;

        self.load_keys_from_references()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delete_file(path: &str) {
        match fs::remove_file(path) {
            Ok(_) => (),
            Err(e) => {
                println!("Failed to delete file {}: {}", path, e);
            }
        }
    }

    fn delete_folder(path: &str) {
        match fs::remove_dir_all(path) {
            Ok(_) => (),
            Err(e) => {
                println!("Failed to delete folder {}: {}", path, e);
            }
        }
    }

    #[test]
    fn test_load_database_keys() {
        let path = "/tmp/.keyFile";
        defer! {
            delete_file(path);
        }
    }
}