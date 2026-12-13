use std::path::{PathBuf, Path};
use crate::errors::errors::{CustomError, ErrorType};
use crate::sqltypes::sqltypes::SqlTypes;
use crate::cypto_engine::engine::CryptoEngine;
use std::fs::{File, OpenOptions, read_dir, read, write};
use std::io::{Write, ErrorKind};
use rand::distr::{Alphanumeric, SampleString};

pub struct Column {
    name: String,
    data_type: SqlTypes,
}

impl Column{
    pub fn new(name: String, dtype: SqlTypes) -> Self{
        return Self{name: name, data_type: dtype}
    }

    pub fn read_columns_from_file(path: &str) -> Result<Vec<Column>, CustomError>{
        let mut columns: Vec<Column> = Vec::new();

        let mut file = match read(format!("{}{}", path, ".columns")) {
            Ok(f) => {f}
            Err(e) => {return Err(CustomError{err_type: ErrorType::FileError, err_content: e.to_string()})}
        };

        while file.len() > 0 {
            let cname_len = u16::from_be_bytes([file[0], file[1]]) as usize;
            let cname = String::from_utf8_lossy(&file[2..2+cname_len]).to_string();

            file.drain(0..2 + cname_len);

            let ctype_len = u32::from_be_bytes(file[0..3].try_into().unwrap()) as usize;
            let ctype = match SqlTypes::deserialize(&file[4..4+ ctype_len]){
                Ok(t) => {t}
                Err(e) => {return Err(e)}
            };

            columns.push(Column{name: cname, data_type: ctype});
        }

        return Ok(columns)
    }
}

pub struct Table<'a> {
    path: String,
    crypto_engine: &'a CryptoEngine,
    columns: Vec<Column>,
    key: &'a [u8]
}

impl<'a> Table<'a> {

    pub fn fetch_table(path: String, key: &'a [u8], crypto: &'a CryptoEngine) -> Result<Self, CustomError> {

        let f_cols: Vec<Column> = Vec::new();

        let mut t = Self{
            path: path,
            crypto_engine: crypto,
            columns: f_cols,
            key: key
        };

        match t.load_columns() {
            Ok(_) => Ok(t),
            Err(e) => Err(e)
        }
    }

    fn create_columns_file(&self, columns_serialized: &[u8]) -> Result<(), CustomError> {
        let mut file = match File::create(self.path.clone() + "/columns.row") {
            Ok(file) => file,
            Err(e) => {
                return Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() })  
            }
        };

        match file.write_all(columns_serialized) {
            Ok(_) => (),
            Err(e) => {
                return Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() })  
            }
        };
        
        Ok(())
    }

    fn cascade_db_function<F, Args>(&self, f: F, args: Args) -> Result<(), CustomError> 
    where 
        F: Fn(Row, &Args) -> Result<(), CustomError>,
        Args: Clone,
    {

        let files = read_dir(&self.path).unwrap_or_else(|_| panic!("Failed to read directory: {}", self.path));

        for file in files {
            let loaded_file = match file {
                Ok(f) => {f}
                Err(e) => {
                    return Err(CustomError{err_type: ErrorType::FileError, err_content: e.to_string()});
                }
            };

            let file_path = loaded_file.path();
            let file_name = loaded_file.file_name().into_string().unwrap();

            let row = match Row::load_from_file(&file_path, self.crypto_engine, &self.columns, self.key) {
                Ok(r) => r,
                Err(e) => return Err(e)
            };
            if file_path.is_file() && file_name.ends_with(".row") {
                //function must incorporate reading from path, else row-altering cases can not be treated
                match f(row, &args) {
                    Ok(_) => {}
                    Err(e) => {return Err(e)}
                };
            }
        }

        Ok(())
    }

    pub fn load_columns(&mut self) -> Result<(), CustomError> {
        self.columns = match Column::read_columns_from_file(&self.path) {
            Ok(columns) => {columns}
            Err(e) => {return Err(e)}
        };
        
        return Ok(())
    }

    pub fn create_row(&self, bytes:Vec<Vec<u8>> ) -> Result<(), CustomError>{
        match Row::create_row_from_bytes(self.get_path(), bytes) {
            Ok(_) => Ok(()),
            Err(e) => Err(e)
        }

    }

    pub fn get_path(&self) -> String {
        return self.path.clone()
    }
}

pub struct Row<'a> {
    columns: &'a [Column],
    fields: Vec<Vec<u8>>,
    path: &'a PathBuf
}

impl<'a> Row<'a> {
    pub fn load_from_file(file: &'a PathBuf, crypto: &'a CryptoEngine, columns: &'a [Column], key: &[u8]) -> Result<Self, CustomError> {
        let loaded_file = match read(file) {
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
            let field_len = u32::from_be_bytes(parsed_file[0..3].try_into().unwrap()) as usize;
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

        return match write(self.path, encrypted_bytes){
            Ok(_) => {Ok(())}
            Err(e) => {
                Err(CustomError{err_type: ErrorType::FileError, err_content: e.to_string()})
            }
        };
    }

    pub fn create_row_from_bytes(table_path: String, bytes: Vec::<Vec<u8>>) -> Result<(), CustomError> {
        
        let mut s: String = Alphanumeric.sample_string(&mut rand::rng(), 64);
        let mut filepath = format!{"{}{}.row", table_path, &s};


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
                    filepath = format!{"{}{}.row", table_path, &s};
                    borrowed_path = PathBuf::from(filepath.clone());
                    dir = Path::new(&borrowed_path);
                }, // name already in use
                Err(e) => return Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() }), // a real error (permissions, missing folder, ...)
            }
        }

        for buffer in bytes {
            let length: u32 = buffer.len() as u32;
            let mut wr_vec = length.to_be_bytes().to_vec();
            wr_vec.extend(buffer);
            match write(dir, wr_vec) {
                Ok(_) => {}
                Err(e) => {
                    return Err(CustomError{err_type: ErrorType::FileError, err_content: e.to_string()})
                }
            }
        }

        return Ok(())
    }

    pub fn add_column(&mut self, size: u32, crypto: &'a CryptoEngine, key: &[u8]) -> Result<(), CustomError> {
        let contents = match read(self.path) {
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

        match write(self.path, encrypted_bytes) {
            Ok(_) => Ok(()),
            Err(e) => Err(CustomError{err_type: ErrorType::FileError, err_content: e.to_string()})
        }
    }

    fn remove_column(&mut self, index: usize, crypto: &'a CryptoEngine, key: &[u8]) -> Result<(), CustomError> {
        let mut general_index: usize = 0;
        let mut field_index: usize = 0;

        let contents = match read(self.path) {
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

        match write(self.path, encrypted_bytes) {
            Ok(_) => Ok(()),
            Err(e) => Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() })
        }

    }

    fn alter_field(&mut self, index: usize, new_val: Vec<u8>, crypto: &CryptoEngine, key: &[u8]) -> Result<(), CustomError> {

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
        wr_cont.extend(new_val);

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
            Ok(_) => Ok(()),
            Err(e) => Err(CustomError { err_type: ErrorType::FileError, err_content: e.to_string() })
        }
    }
}
