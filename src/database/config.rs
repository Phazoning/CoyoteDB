use super::structs::{Column, ConstraintType};
use super::table::Table;

use crate::tpm::TPM;
use crate::crypto_engine::engine::CryptoEngine;
use crate::buffer::buffer::Buffer;
use crate::errors::errors::{CustomError, ErrorType};
use std::env;
use std::fs::{File, OpenOptions, create_dir_all, read, remove_dir_all, create_dir};
use std::io::Write;
use std::path::Path;
use std::collections::HashMap;


pub struct DatabaseConfig {
    database_path: String,
    tables: String,
    key_ref: String,
    database_keys: HashMap<String, Buffer>,
    crypto_engine: CryptoEngine,
    tpm: TPM,
}

impl DatabaseConfig {

    pub fn new_from_env(is_test: bool) -> Result<Self, CustomError> {
        
        match dotenvy::dotenv() {
            Ok(_) => (),

            Err(e) => {
                return Err(CustomError { err_type:ErrorType::EnvError, err_content: e.to_string() })
            }
        } 
        
        let db_path = match env::var("DATABASE_PATH") {
            Ok(path) => path + "/Coyote",
            Err(_) => {
                println!("DATABASE_PATH not set in .env file, using default path");
                "/Coyote".to_string()
            }
        };

        let db_keys_path = match env::var("DATABASE_KEYS_PATH") {
            Ok(path) => path,
            Err(_) => {
                println!("DATABASE_KEYS_PATH not set in .env file, using default path");
                "/Coyote/.keyFile".to_string()
            }
        };

        let tpm: TPM;

        match is_test {
            true => {
                tpm = TPM::new_for_test();
            },
            false => {
                tpm = match TPM::new() {
                    Ok(tpm) => {
                        tpm
                    }

                    Err(e) => {
                        return Err(e)
                    }
                };
            }
        }
        

        let tables_path = db_path.clone() + "/tables";

        let engine = CryptoEngine::new();


        let mut ret = DatabaseConfig {
            database_path: db_path,
            database_keys: HashMap::new(),
            tables: tables_path,
            key_ref: db_keys_path.clone(),
            tpm: tpm,
            crypto_engine: engine,
        };

        println!("Checking for database folder");
        //checks if the database folder exists. If not, and the path is valid, it creates it, else it returns an error
        match ret.make_database_folder(){
            Ok(_) => {},
            Err(e) => {
                return Err(e)
            }
        }

        println!("Checking for database keys file");
        //checks if there is a database keys file, if not it creates one
        match ret.make_database_keys_file() {
            Ok(_) => {},
            Err(e) => return Err(e)
        }

        println!("Checking for database tables folder");
        //If the tables folder does not exist, it creates it
        match ret.make_database_tables_folder() {
            Ok(_) => {}, 
            Err(e) => return Err(e)
        }

        println!("Loading keys from references");
        match ret.load_keys_from_references(is_test) {
            Ok(_) => {}

            Err(e) => {return Err(e)}
        }

        return Ok(ret);
    }

    fn make_database_folder(&self) -> Result<(), CustomError> {
    let db_path = Path::new(&self.database_path);

    if db_path.is_dir() {
        return Ok(());
    }

    let parent = match db_path.parent() {
        Some(p) => p,
        None => return Err(CustomError { err_type: ErrorType::FolderError, err_content: "Database path has no parent".to_string() })
    };

    if !parent.is_dir() {
        return Err(CustomError { err_type: ErrorType::FolderError, err_content: "Generic path does not exist".to_string() });
    }

    match create_dir(db_path) {
        Ok(_) => Ok(()),
        Err(e) => Err(CustomError { err_type: ErrorType::FolderError, err_content: format!("{}: {}", db_path.display(), e) })
    }
}

    fn load_database_keys(&self) -> Result<HashMap<String, Buffer>, CustomError> {
        let mut ret: HashMap<String, Buffer> = HashMap::new();

        match Path::new(&self.key_ref).exists() {
            true => {
                println!("Path exists")
            },
            false => {
                print!("Path {} does not exist", &self.key_ref)
            }
        }

        let mut keyfile = match read(&self.key_ref) {
            Ok(contents) => contents,
            Err(e) => {
                return Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() })
            }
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

        return Ok(ret); 
    }

    fn make_database_keys_file(&self) -> Result<(), CustomError> {
        match Path::new(&self.key_ref).exists(){
            true => {Ok(())},
            false => {
                File::create(format!("{}/{}", &self.database_path, ".keyFile"))
                    .map(|_| ())
                    .map_err(|e| CustomError {
                        err_type: ErrorType::FileError,
                        err_content: e.to_string(),
                    }
                )
            }
        }
        
    }

    fn make_database_tables_folder(&self) -> Result<(), CustomError> {
        match Path::new(&self.tables).exists(){
            true => {
                Ok(())
            }

            false => {
                match create_dir_all(&self.tables) {
                    Ok(e) => {
                        Ok(e)
                    },
                    Err(e) => {
                        return Err(CustomError {
                            err_type: ErrorType::FolderError,
                            err_content: e.to_string()
                        })  
                    }
                }
            }
        }
    }

    fn load_keys_from_references(&mut self, is_test: bool) -> Result<(), CustomError> {

        let mut database_keys = match self.load_database_keys() {
            Ok(keys) => {
                keys
            },
            Err(e) => {
                return Err(e)
            }
        };

        for (key, value) in &mut database_keys {
            if is_test {
                let t_val = CryptoEngine::generate_key_AES256().to_vec();

                self.database_keys.insert(key.clone(), Buffer::from_vec(t_val));
            } else {    
                let value_as_int = u32::from_be_bytes(
                    value.get_self_buffer().as_slice().try_into().unwrap(),
                );

                let loaded_key = match self.tpm.unseal(value_as_int) {
                    Ok(loaded) => loaded,
                    Err(e) => {
                    return Err(e)
                    }
                };
                self.database_keys.insert(key.clone(), Buffer::from_vec(loaded_key));
            }
        };
        Ok(())
    }

    pub fn add_key(&mut self, name: String, sealed_key: u32, is_test: bool) -> Result<(), CustomError> {
        
        if self.database_keys.contains_key(&name) {
            return Err(CustomError { err_type: ErrorType::TableAlreadyExists, err_content: format!("Key for table {} already exists", name) })
        }

        self.database_keys.insert(name.clone(), Buffer::from_vec(sealed_key.to_be_bytes().to_vec()));

        let mut keyfile = match OpenOptions::new()
            .write(true)
            .append(true)
            .open(&self.key_ref) {
                Ok(file) => file,
                Err(e) => {
                    return Err(CustomError{
                        err_type: ErrorType::FileError,
                        err_content: e.to_string()
                    })
                }
            };

        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len() as u16;
        let key_bytes = u32::to_be_bytes(sealed_key);
        let key_len: i16 = 0x04;


        match keyfile.write_all(&name_len.to_be_bytes()) {
            Ok(_) => {},
            Err(e) => {
                return Err(CustomError { err_type:ErrorType::FileError, err_content: e.to_string() })
            }
        };

        match keyfile.write_all(name_bytes) {
            Ok(_) => {},
            Err(e) => {
                return Err(CustomError { err_type:ErrorType::FileError, err_content: e.to_string() })
            }
        };
        match keyfile.write_all(&key_len.to_be_bytes()) {
            Ok(_) => {},
            Err(e) => {
                return Err(CustomError { err_type:ErrorType::FileError, err_content: e.to_string() })
            }
        };
        match keyfile.write_all(&key_bytes) {
            Ok(_) => {},
            Err(e) => {
                return Err(CustomError { err_type:ErrorType::FileError, err_content: e.to_string() })
            }
        };

        self.load_keys_from_references(is_test)
    }

    pub fn remove_key(&mut self, name_to_remove: String, is_test: bool) -> Result<(), CustomError> {
        
        if !self.database_keys.contains_key(&name_to_remove) {
            return Err(CustomError { err_type: ErrorType::TableKeyNotfoundError, err_content: format!("Key for table {} does not exist", name_to_remove)})
        }

        let mut keyfile = match read(&self.key_ref) {
            Ok(contents) => contents,
            Err(e) => {
                return Err(CustomError { err_type:ErrorType::FileError, err_content: e.to_string() })
            }
        };

        let mut index = 0;
        let mut lesser_index = 0;

        while keyfile.len() > 0 {
            let name_len = u16::from_be_bytes([keyfile[index], keyfile[index+1]]) as usize;
            let name = String::from_utf8_lossy(&keyfile[2..2 + name_len]).to_string();

            index += 2 + name_len;

            let key_len = u16::from_be_bytes([keyfile[index], keyfile[index+1]]) as usize;
            let _key = keyfile[2..2 + key_len].to_vec();

            index += key_len + 2;

            if name == name_to_remove {
                keyfile.drain(lesser_index..index);
                break;
            }

            lesser_index += 2 + name_len;
            lesser_index += key_len + 2;
        }

        let mut keyfile_writer = match OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&self.key_ref) {
                Ok(file) => file,
                Err(e) => {
                    return Err(
                        CustomError{
                            err_type: ErrorType::FileError,
                            err_content: e.to_string()
                        }
                    )
                }
            };

        match keyfile_writer.write_all(&keyfile) {
            Ok(_) => {},
            Err(e) => {
                return Err(CustomError { err_type:ErrorType::FileError, err_content: e.to_string() })
            }
        };

        self.load_keys_from_references(is_test)
    }

    pub fn get_tables_path(&self) -> String {
        return self.tables.clone()
    }

    pub fn get_table<'a>(&'a self, name: String) -> Result<Table<'a>, CustomError> {
        
        let key = match &self.database_keys.get(&name){
            Some(key) => key.get_self_buffer(),
            _ => return Err(CustomError { err_type: ErrorType::TableKeyNotfoundError, err_content: format!("Unable to get key for table {}", name)})
        };

        let table_path = format!("{}/{}", self.tables, name);

        if !Path::new(&table_path).is_dir() {
            println!("Path not found, {}", &table_path);
            return Err(CustomError{err_type: ErrorType::TableNotFoundError, err_content: format!("path to table {} not found", &name)});
        }

        Table::fetch_table(table_path, key, &self.crypto_engine)
    }

    pub fn create_table(&mut self, name: &str, columns: Vec<Column>, is_test: bool) -> Result<(), CustomError> {
        let key = CryptoEngine::generate_key_AES256();

        let table_path = format!("{}/{}", self.tables, name);

        if Path::new(&table_path).exists() {
            return Err(CustomError{err_type: ErrorType::TableAlreadyExists, err_content: format!("Table {} already exists", &name)})
        }

        if is_test {
            match self.add_key(name.to_string(), 0x1234, is_test){
                Ok(_) => {},
                Err(e) => return Err(e)
            }
        } else {
            //these errors are parsed to CustomError in spite of being CustomErrors themselves in order to give way to TPM module independization
            let primary_response = match self.tpm.create_primary(){
                Ok(r) => r,
                Err(e) => return Err(CustomError { err_type: ErrorType::TpmAuthError, err_content: e.err_content })
            };

            let sealed_response = match self.tpm.create_sealed(primary_response.get_object_handle(), &key){
                Ok(r) => r,
                Err(e) => return Err(CustomError { err_type: ErrorType::TpmAuthError, err_content: e.err_content })
            };

            let loaded_response = match self.tpm.load_sealed(
                primary_response.get_object_handle(), 
                &sealed_response.get_private(), 
                &sealed_response.get_public()
            ){
                Ok(r) => r,
                Err(e) => return Err(CustomError { err_type: ErrorType::TpmAuthError, err_content: e.err_content })
            };

            match self.add_key(name.to_string(), loaded_response.get_object_handle(), is_test){
                Ok(_) => {},
                Err(e) => return Err(e)
            }
        }

        match create_dir(&table_path){
            Ok(_) => {}
            Err(e) => return Err(CustomError { err_type: ErrorType::FolderError, err_content: e.to_string() }) 
        }

        let mut table = Table::new_from_values(table_path, &key, &self.crypto_engine, columns);

        match table.write_columns(){
            Ok(_) => Ok(()),
            Err(e) => Err(e)
        }
    }

    pub fn delete_table(&mut self, name: &str, is_test: bool) -> Result<(), CustomError> {

        let path_str = format!("{}/{}", &self.tables, name);

        if !Path::new(&path_str).is_dir() {
            return Err(CustomError { err_type: ErrorType::TableNotFoundError, err_content: format!("Table {} does not exist", name)})
        }

        match remove_dir_all(path_str) {
            Ok(_) => {},
            Err(e) => return Err(CustomError { err_type: ErrorType::FolderError, err_content: e.to_string() })
        }

        match self.remove_key(name.to_string(), is_test) {
            Ok(_) => Ok(()),
            Err(e) => Err(e)
        }
    }

}

#[cfg(test)]
mod tests {
    use std::fs::{remove_dir_all, remove_file};
    use crate::sqlstructs::sqltypes::SqlTypes;

    use super::*;
    use defer_rs::{defer};

    const COYOTEBASE: &'static str = "/tmp/Coyote";

    fn create_sample_columns() -> Vec<Column> {
        let mut t_cols_res: Vec<ConstraintType> = Vec::new();
        t_cols_res.push(ConstraintType::Nihil);
        let mut t_cols: Vec<Column> = Vec::new();
        t_cols.push(Column::new("id".to_string(), SqlTypes::UInt8, t_cols_res));
        
        return t_cols
    } 

    #[test]
    fn create_zero_config_test(){
        defer!(remove_dir_all(COYOTEBASE).unwrap());

        let _ = match DatabaseConfig::new_from_env(true){
            Ok(_) => {},
            Err(e) => {
                panic!("new_from_env failed: {:?} {}", e.err_type, e.err_content)
            }
        };
    }

    #[test]
    fn add_key_test(){
        defer!(remove_dir_all(COYOTEBASE).unwrap());
        let mut conf = match DatabaseConfig::new_from_env(true) {
            Ok(c) => c,
            Err(e) => {
                panic!("Unable to create db configuration, {}", e.err_content)
            }
        };

        let key: u32 = 0x1234;

        match conf.add_key("test".to_string(), key, true) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to add key to db configuration, {}", e.err_content)
            }
        }
    }

    #[test]
    fn add_key_sadpath_test(){
        defer!(remove_dir_all(COYOTEBASE).unwrap());
        let mut conf = match DatabaseConfig::new_from_env(true) {
            Ok(c) => c,
            Err(e) => {
                panic!("Unable to create db configuration, {}", e.err_content)
            }
        };

        let key: u32 = 0x1234;

        match conf.add_key("test".to_string(), key, true) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to add key to db configuration, {}", e.err_content)
            }
        }
    }
    
    #[test]
    fn remove_key_test(){
        defer!(remove_dir_all(COYOTEBASE).unwrap());
        let mut conf = match DatabaseConfig::new_from_env(true) {
            Ok(c) => c,
            Err(e) => {
                panic!("Unable to create db configuration, {}", e.err_content)
            }
        };

        let key: u32 = 0x1234;

        match conf.add_key("test".to_string(), key, true) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to add key to db configuration, {}", e.err_content)
            }
        }

        match conf.remove_key("test".to_string(), true){
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to remove key from db configuration, {}", e.err_content)
            }
        }
    }

    #[test]
    fn remove_key_sadpath_test(){
        defer!(remove_dir_all(COYOTEBASE).unwrap());
        let mut conf = match DatabaseConfig::new_from_env(true) {
            Ok(c) => c,
            Err(e) => {
                panic!("Unable to create db configuration, {}", e.err_content)
            }
        };

        let key: u32 = 0x1234;

        match conf.add_key("test".to_string(), key, true) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to add key to db configuration, {}", e.err_content)
            }
        }

        match conf.remove_key("not-exists".to_string(), true){
            Ok(_) => {
                panic!("Removed non-existent key");
            },
            Err(_) => {}
        }
    }
    

    #[test]
    fn create_table_test(){
        defer!(remove_dir_all(COYOTEBASE).unwrap());

        let mut cfg = match DatabaseConfig::new_from_env(true) {
            Ok(c) => c,
            Err(e) => {
                panic!("new_from_env failed: {:?} {}", e.err_type, e.err_content)
            }
        };

        let t_name = "test_table";
        let t_cols = create_sample_columns();

        match cfg.create_table(t_name, t_cols, true) {
            Ok(_) => {},
            Err(e) => {
                panic!("create_table failed, error: {}", e.err_content)
            }
        }
    }

    #[test]
    fn create_table_sadpath_test(){
        defer!(remove_dir_all(COYOTEBASE).unwrap());

        let mut cfg = match DatabaseConfig::new_from_env(true) {
            Ok(c) => c,
            Err(e) => {
                panic!("new_from_env failed: {:?} {}", e.err_type, e.err_content)
            }
        };

        let t_name = "test_table";
        let t_cols = create_sample_columns();

        match cfg.create_table(t_name, t_cols, true) {
            Ok(_) => {},
            Err(e) => {
                panic!("create_table failed, error: {}", e.err_content)
            }
        }
    }


    #[test]
    fn delete_table_test(){
        defer!(remove_dir_all(COYOTEBASE).unwrap());

        let mut cfg = match DatabaseConfig::new_from_env(true) {
            Ok(c) => c,
            Err(e) => {
                panic!("new_from_env failed: {:?} {}", e.err_type, e.err_content)
            }
        };

        let t_name = "test_table";
        let t_cols= create_sample_columns();

        match cfg.create_table(t_name, t_cols, true) {
            Ok(_) => {},
            Err(e) => {
                panic!("create_table failed, error: {}", e.err_content)
            }
        }

        match cfg.delete_table(t_name, true) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to delete table as-is, {}", e.err_content)
            }
        }
    }

    #[test]
    fn delete_table_sadpath_test(){
        defer!(remove_dir_all(COYOTEBASE).unwrap());

        let mut cfg = match DatabaseConfig::new_from_env(true) {
            Ok(c) => c,
            Err(e) => {
                panic!("new_from_env failed: {:?} {}", e.err_type, e.err_content)
            }
        };

        let t_name = "test_table";
        let t_cols= create_sample_columns();

        match cfg.create_table(t_name, t_cols, true) {
            Ok(_) => {},
            Err(e) => {
                panic!("create_table failed, error: {}", e.err_content)
            }
        }

        match cfg.delete_table("not_exists", true) {
            Ok(_) => {
                panic!("Function failed, table does not exist and was deleted ")
            },
            Err(_) => {}
        }
    }

    #[test]
    fn get_table_test(){
        defer!(remove_dir_all(COYOTEBASE).unwrap());

        let mut cfg = match DatabaseConfig::new_from_env(true) {
            Ok(c) => c,
            Err(e) => {
                panic!("new_from_env failed: {:?} {}", e.err_type, e.err_content)
            }
        };

        let t_name = "test_table";
        let t_cols = create_sample_columns();

        match cfg.create_table(&t_name, t_cols, true) {
            Ok(_) => {},
            Err(e) => {
                panic!("create_table failed, error: {}", e.err_content)
            }
        }

        match cfg.get_table(t_name.to_string()){
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to fetch table, {}", e.err_content)
            }
        }
    }

    #[test]
    fn get_table_sadpath_test(){
        defer!(remove_dir_all(COYOTEBASE).unwrap());

        let mut cfg = match DatabaseConfig::new_from_env(true) {
            Ok(c) => c,
            Err(e) => {
                panic!("new_from_env failed: {:?} {}", e.err_type, e.err_content)
            }
        };

        let t_name = "test_table";
        let t_cols = create_sample_columns();

        match cfg.create_table(&t_name, t_cols, true) {
            Ok(_) => {},
            Err(e) => {
                panic!("create_table failed, error: {}", e.err_content)
            }
        }

        match cfg.get_table("not_exist".to_string()){
            Ok(_) => {
                panic!("Fetched non-existent table")
            },
            Err(_) => {}
        }
    }
}