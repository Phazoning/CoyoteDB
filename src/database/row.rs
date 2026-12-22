use super::structs::Column;
use crate::errors::errors::{CustomError, ErrorType};
use crate::crypto_engine::engine::CryptoEngine;
use std::fs::{OpenOptions, read, remove_file, write};
use std::path::{PathBuf, Path};
use rand::distr::{Alphanumeric, SampleString};
use std::io::{ErrorKind};

#[derive(Clone)]
pub struct Row<'a> {
    columns: &'a [Column],
    fields: Vec<Vec<u8>>,
    path: PathBuf
}

impl<'a> Row<'a> {
    pub fn load_from_file(file: PathBuf, crypto:&'a CryptoEngine,  columns: &'a [Column], key: &[u8]) -> Result<Self, CustomError> {
        let loaded_file = match read(&file) {
            Ok(f) => {f}
            Err(e) => {return Err(CustomError{err_type: ErrorType::FileError, err_content: e.to_string()})}
        };

        let aes_key = match CryptoEngine::load_key_from_bytes(key) {
            Ok(k) => k,
            Err(e) => {return Err(e)}
        };

        let mut parsed_file = match crypto.decrypt_AES256(&aes_key, &loaded_file, b"") {
            Ok(f) => {f}
            Err(e) => {return Err(CustomError { err_type:ErrorType::FileError, err_content: e.to_string() })}
        };

        let mut fields: Vec<Vec<u8>> = Vec::new();

        while parsed_file.len() > 0 {
            let field_len = u32::from_be_bytes(parsed_file[0..4].try_into().unwrap()) as usize;
            let field = parsed_file[4..4 + field_len].to_vec();

            fields.push(field);

            parsed_file.drain(0..4 + field_len);
        }

        return Ok(
            Row {columns: columns, fields: fields, path: file}
        )
    }

    pub fn serialize_to_file(&self, crypto: &'a CryptoEngine, key: &[u8]) -> Result<(), CustomError>{

        let mut bytes: Vec<u8> = Vec::new();

        for e in &self.fields{
            let length = e.len() as u32;
            bytes.extend(u32::to_be_bytes(length));
            bytes.extend(e)
        } 

        let aes_key = match CryptoEngine::load_key_from_bytes(key) {
            Ok(k) => k,
            Err(e) => {return Err(e)}
        };

        
        let encrypted_bytes = match crypto.encrypt_AES256(&aes_key, &bytes, b""){
            Ok(b) => {b}
            Err(e) => {
                return Err(CustomError { err_type: ErrorType::ParsingCryptoKeyError, err_content: e.to_string() })
            }
        };

        return match write(&self.path, encrypted_bytes){
            Ok(_) => {Ok(())}
            Err(e) => {
                Err(CustomError{err_type: ErrorType::FileError, err_content: e.to_string()})
            }
        };
    }

    pub fn create_row_from_bytes(table_path: String, bytes: Vec::<Vec<u8>>, key: &[u8]) -> Result<(), CustomError> {
        
        let mut s: String = Alphanumeric.sample_string(&mut rand::rng(), 64);
        let mut filepath = format!{"{}/{}.row", table_path, &s};


        let mut borrowed_path = PathBuf::from(filepath.clone());
        let mut dir = Path::new(&borrowed_path);

        loop {

            match OpenOptions::new()
                .write(true)
                .create_new(true) // fails if the file already exists
                .open(dir)
            {
                Ok(_) => {
                    break;
                },
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    s = Alphanumeric.sample_string(&mut rand::rng(), 64);
                    filepath = format!{"{}/{}.row", table_path, &s};
                    borrowed_path = PathBuf::from(filepath.clone());
                    dir = Path::new(&borrowed_path);
                }, // name already in use
                Err(e) => return Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() }), // a real error (permissions, missing folder, ...)
            }
        }

        let mut file_bytes: Vec<u8> = Vec::new();

        for buffer in bytes {
            let length: u32 = buffer.len() as u32;
            let mut wr_vec = length.to_be_bytes().to_vec();
            wr_vec.extend(buffer);
            file_bytes.extend(wr_vec);
        }

        let temp_engine = CryptoEngine::new();
        let loaded_key = match CryptoEngine::load_key_from_bytes(key) {
            Ok(k) => k,
            Err(e) => return Err(e)
        };

        let encrypted = match temp_engine.encrypt_AES256(&loaded_key, &file_bytes, b"") {
            Ok(b) => b,
            Err(e) => return Err(CustomError { err_type: ErrorType::ParsingCryptoKeyError, err_content: e.to_string() })
        };

        match write(dir, encrypted) {
            Ok(_) => {}
            Err(e) => {
                return Err(CustomError{err_type: ErrorType::FileError, err_content: e.to_string()})
            }
        }

        return Ok(())
    }

    pub fn add_column(&mut self, size: u32, crypto: &'a CryptoEngine, key: &[u8]) -> Result<(), CustomError> {
        let contents = match read(&self.path) {
            Ok(b) => b,
            Err(e) => {
                return Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() })
            }
        };

        let aes_key = match CryptoEngine::load_key_from_bytes(key) {
            Ok(k) => k,
            Err(e) => {return Err(e)}
        };

        let mut parsed_contents = match crypto.decrypt_AES256(&aes_key, &contents, b"") {
            Ok(f) => {f}
            Err(e) => {return Err(CustomError { err_type:ErrorType::FileError, err_content: e.to_string() })}
        };

        parsed_contents.extend(size.to_be_bytes().to_vec());
        let mut write_val: Vec<u8> = Vec::new();

        while write_val.len() < size as usize {
            write_val.push(0x0);
        }

        parsed_contents.extend(write_val);

        let encrypted_bytes = match crypto.encrypt_AES256(&aes_key, &parsed_contents, b""){
            Ok(b) => {b}
            Err(e) => {
                return Err(CustomError { err_type: ErrorType::ParsingCryptoKeyError, err_content: e.to_string() })
            }
        };

        self.fields.push(Vec::new());

        match write(&self.path, encrypted_bytes) {
            Ok(_) => Ok(()),
            Err(e) => Err(CustomError{err_type: ErrorType::FileError, err_content: e.to_string()})
        }
    }

    pub fn remove_column(&mut self, index: usize, crypto: &'a CryptoEngine, key: &[u8]) -> Result<(), CustomError> {
        let mut general_index: usize = 0;
        let mut field_index: usize = 0;

        if index >= self.columns.len() {
            return Err(CustomError { err_type: ErrorType::TableKeyNotfoundError, err_content: "column index too high".to_string() })
        }

        let contents = match read(&self.path) {
            Ok(b) => b,
            Err(e) => {
                return Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() })
            }
        };

        let aes_key = match CryptoEngine::load_key_from_bytes(key) {
            Ok(k) => k,
            Err(e) => {return Err(e)}
        };

        let mut parsed_contents = match crypto.decrypt_AES256(&aes_key, &contents, b"") {
            Ok(f) => {f}
            Err(e) => {return Err(CustomError { err_type:ErrorType::FileError, err_content: e.to_string() })}
        };

        while field_index < index {
            let size = u32::from_be_bytes(parsed_contents[general_index..general_index+4].try_into().unwrap()) as usize;
            general_index += 4+size;
            field_index += 1;
        }

        let size = u32::from_be_bytes(contents[general_index..general_index+4].try_into().unwrap()) as usize;

        parsed_contents.drain(general_index..general_index + size);

        let encrypted_bytes = match crypto.encrypt_AES256(&aes_key, &parsed_contents, b""){
            Ok(b) => {b}
            Err(e) => {
                return Err(CustomError { err_type: ErrorType::ParsingCryptoKeyError, err_content: e.to_string() })
            }
        };

        match write(&self.path, encrypted_bytes) {
            Ok(_) => {},
            Err(e) => return Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() })
        }

        self.fields.drain(index..index+1);

        Ok(())
    }

    pub fn alter_field(&mut self, index: usize, new_val: Vec<u8>, crypto: &CryptoEngine, key: &[u8]) -> Result<(), CustomError> {

        let mut general_index: usize = 0;
        let mut field_index: usize = 0;

        let contents = match read(&self.path) {
            Ok(b) => b,
            Err(e) => {
                return Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() })
            }
        };

        let aes_key = match CryptoEngine::load_key_from_bytes(key) {
            Ok(k) => k,
            Err(e) => {return Err(e)}
        };

        let parsed_contents = match crypto.decrypt_AES256(&aes_key, &contents, b"") {
            Ok(f) => {f}
            Err(e) => {return Err(CustomError { err_type:ErrorType::FileError, err_content: e.to_string() })}
        };

        while field_index < index {
            if general_index + 4 > parsed_contents.len() {
                return Err(CustomError { err_type: ErrorType::FileError, err_content: "field index out of range".to_string() })
            }
            let size = u32::from_be_bytes(parsed_contents[general_index..general_index+4].try_into().unwrap()) as usize;
            general_index += 4+size;
            field_index += 1;
        }

        let mut wr_cont = (new_val.len() as u32).to_be_bytes().to_vec();
        wr_cont.extend(&new_val);

        if general_index + 4 > parsed_contents.len() {
            return Err(CustomError { err_type: ErrorType::FileError, err_content: "field index out of range".to_string() })
        }
        let old_size = u32::from_be_bytes(parsed_contents[general_index..general_index+4].try_into().unwrap()) as usize;

        if general_index + 4 + old_size > parsed_contents.len() {
            return Err(CustomError { err_type: ErrorType::FileError, err_content: "field extends past end of file".to_string() })
        }

        let mut wr_buf = Vec::from(&parsed_contents[0..general_index]);
        wr_buf.extend(wr_cont);
        wr_buf.extend_from_slice(&parsed_contents[general_index+4+old_size..parsed_contents.len()]);

        let encrypted_bytes = match crypto.encrypt_AES256(&aes_key, &wr_buf, b""){
            Ok(b) => {b}
            Err(e) => {
                return Err(CustomError { err_type: ErrorType::ParsingCryptoKeyError, err_content: e.to_string() })
            }
        };

        match write(&self.path, encrypted_bytes) {
            Ok(_) => {},
            Err(e) => return Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() })
        }

        self.fields[index] = new_val;

        Ok(())
    }

    pub fn get_column(&self, index: usize) -> Result<&Column, CustomError> {
        if &index >= &self.fields.len() {
            return Err(CustomError { err_type: ErrorType::IndexOutOfRange, err_content: format!("Index {} exceeds columns size", index) })
        }

        Ok(&self.columns[index])
    }

    pub fn get_column_value(&self, index: usize) -> Result<Vec<u8>, CustomError> {
        if &index >= &self.fields.len() {
            return Err(CustomError { err_type: ErrorType::IndexOutOfRange, err_content: format!("Index {} exceeds fields size", index) })
        }

        Ok(self.fields[index].clone())
    }

    pub fn remove_row(&self) -> Result<(), CustomError> {
        match remove_file(&self.path) {
            Ok(_) => Ok(()),
            Err(e) => Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() })
        }
        
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::{path::PathBuf, str::FromStr};
    use defer_rs::{defer};
    use crate::database::structs::{Column, ConstraintType};
    use crate::sqlstructs::sqltypes::SqlTypes;
    use std::fs::{create_dir, remove_dir, remove_dir_all, remove_file};
    use crate::crypto_engine::engine::CryptoEngine;

    const SAMPLEROW: &'static str = "/tmp/0.row";


    fn create_sample_row<'a>(columns: &'a [Column]) -> Row<'a> {
        let mut field_zero: Vec<u8> = Vec::new();

        field_zero.push(0);

        let mut r_fields: Vec<Vec<u8>> = Vec::new();

        r_fields.push(field_zero);

        let file = PathBuf::from_str(SAMPLEROW).unwrap();

        return Row{fields: r_fields, columns: columns, path: file}
    }

    fn create_sample_columns() -> Vec<Column> {
        let mut c_0_cons: Vec<ConstraintType> = Vec::new();
        c_0_cons.push(ConstraintType::Nihil);
        let mut c: Vec<Column> = Vec::new();

        c.push(Column { name: "test".to_string(), data_type: SqlTypes::UInt8, constraints: c_0_cons});
        return  c;
    }

    #[test]
    fn load_from_file_test(){
        let cols = create_sample_columns();
        let row = create_sample_row(&cols);

        let crypto = CryptoEngine::new();
        defer!(remove_file(SAMPLEROW).unwrap());

        let key = CryptoEngine::generate_key_AES256();


        match row.serialize_to_file(&crypto, &key) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create file, {}", e.err_content)
            }
        }

        match Row::load_from_file(PathBuf::from_str(SAMPLEROW).unwrap(), &crypto, row.columns, &key) {
            Ok(r) => {
                if r.fields != row.fields {
                    panic!("Something went wrong, fields do not match, {:?} does not equal {:?}", r.fields, row.fields)
                }
            },
            Err(e) => {
                panic!("Unable to load from file, {}", e.err_content)
            }
        };
    }

    #[test]
    fn serialize_to_file_test(){

        let cols = create_sample_columns();
        let row = create_sample_row(&cols);

        let crypto = CryptoEngine::new();
        defer!(remove_file(SAMPLEROW).unwrap());

        let key = CryptoEngine::generate_key_AES256();


        match row.serialize_to_file(&crypto, &key) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create file, {}", e.err_content)
            }
        }
    }

    #[test]
    fn create_row_from_bytes_test(){

        let key = CryptoEngine::generate_key_AES256();

        let table_path = "/tmp/table".to_string();

        match create_dir(&table_path){
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create test table directory, {}", e.to_string())
            }
        }
        defer!(remove_dir_all(&table_path).unwrap());

        let mut bytes: Vec<Vec<u8>> = Vec::new();
        bytes.push(Vec::new());

        match Row::create_row_from_bytes(table_path.clone(), bytes, &key){
            Ok(_) => {}
            Err(e) => {
                panic!("Unable to create row from bytes, {}", e.err_content)
            }
        }
    }

    #[test]
    fn add_column_test(){
        let cols = create_sample_columns();
        let mut row = create_sample_row(&cols);

        let crypto = CryptoEngine::new();
        defer!(remove_file(SAMPLEROW).unwrap());

        let key = CryptoEngine::generate_key_AES256();

        match row.serialize_to_file(&crypto, &key) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create file, {}", e.err_content)
            }
        }

        match row.add_column(0, &crypto, &key){
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to add column to row, {}", e.err_content)
            }
        }
    }

    #[test]
    fn remove_column_test(){
        let cols = create_sample_columns();
        let mut row = create_sample_row(&cols);

        let crypto = CryptoEngine::new();
        defer!(remove_file(SAMPLEROW).unwrap());

        let key = CryptoEngine::generate_key_AES256();

        match row.serialize_to_file(&crypto, &key) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create file, {}", e.err_content)
            }
        }

        match row.remove_column(0, &crypto, &key){
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to remove column to row, {}", e.err_content)
            }
        }
    }

    fn remove_column_column_not_existent_test(){
        let cols = create_sample_columns();
        let mut row = create_sample_row(&cols);

        let crypto = CryptoEngine::new();
        defer!(remove_file(SAMPLEROW).unwrap());

        let key = CryptoEngine::generate_key_AES256();

        match row.serialize_to_file(&crypto, &key) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create file, {}", e.err_content)
            }
        }

        match row.remove_column(0, &crypto, &key){
            Ok(_) => {
                panic!("Removed non-existent column")
            },
            Err(e) => {}
        }
    }

    #[test]
    fn alter_field_test(){
        let cols = create_sample_columns();
        let mut row = create_sample_row(&cols);

        let crypto = CryptoEngine::new();
        defer!(remove_file(SAMPLEROW).unwrap());

        let key = CryptoEngine::generate_key_AES256();

        match row.serialize_to_file(&crypto, &key) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create file, {}", e.err_content)
            }
        }

        let n_val: Vec<u8> = vec!(4 as u8);

        match row.alter_field(0, n_val, &crypto, &key){
            Ok(_) => {},
            Err(e) => {
                panic!("unable to alter row field, {}", e.err_content)
            }
        }
    }

    #[test]
    fn alter_field_test_column_not_existent(){
        let cols = create_sample_columns();
        let mut row = create_sample_row(&cols);

        let crypto = CryptoEngine::new();
        defer!(remove_file(SAMPLEROW).unwrap());

        let key = CryptoEngine::generate_key_AES256();

        match row.serialize_to_file(&crypto, &key) {
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to create file, {}", e.err_content)
            }
        }

        let n_val: Vec<u8> = vec!(4 as u8);

        match row.alter_field(1, n_val, &crypto, &key){
            Ok(_) => {
                panic!("Non-existent field was altered")
            },
            Err(_) => {}
        }
    }

    #[test]
    fn get_column_test(){
        let cols = create_sample_columns();
        let row = create_sample_row(&cols);

        match row.get_column(0){
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to fetch row column, {}", e.err_content)
            }
        }
    }

     #[test]
    fn get_column_not_existent_test(){
        let cols = create_sample_columns();
        let row = create_sample_row(&cols);

        match row.get_column(1){
            Ok(v) => {
                panic!("Retrieved non-existent column, {}", v.name)
            },
            Err(_) => {}
        }
    }

    #[test]
    fn get_column_value_test(){
        let cols = create_sample_columns();
        let row = create_sample_row(&cols);

        match row.get_column_value(0){
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to fetch row column value, {}", e.err_content)
            }
        }
    }

    #[test]
    fn get_column_value_column_not_existent_test(){
        let cols = create_sample_columns();
        let row = create_sample_row(&cols);

        match row.get_column_value(1){
            Ok(v) => {
                panic!("retrieved malformed value from row, {:?}", v)
            },
            Err(_) => {}
        }
    }

    #[test]
    fn remove_row_test(){
        let cols = create_sample_columns();
        let row = create_sample_row(&cols);

        let crypto = CryptoEngine::new();

        let key = CryptoEngine::generate_key_AES256();

        match row.serialize_to_file(&crypto, &key) {
            Ok(_) => {},
            Err(e) => {
                remove_file(SAMPLEROW).unwrap();
                panic!("Unable to create file, {}", e.err_content)
            }
        }

        match row.remove_row() {
            Ok(_) => {},
            Err(e) => {
                remove_file(SAMPLEROW).unwrap();
                panic!("Unable to remove row through method, {}", e.err_content)
            }
        }
    }
}