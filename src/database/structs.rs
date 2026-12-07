use std::collections::HashMap;
use std::path::PathBuf;
use crate::errors::errors::{CustomError, ErrorType};
use crate::sqltypes::sqltypes::SqlTypes;
use crate::cypto_engine::engine::CryptoEngine;
use std::fs::{File, read_dir, read};
use std::io::Write;

pub struct Tables {
    reference: HashMap<String, String>,
}

impl Tables {
    pub fn new_from_path(path: &str) -> Result<Self, CustomError> {

        let mut reference = HashMap::new();

        let folders = read_dir(path).unwrap_or_else(|_| panic!("Failed to read directory: {}", path));

        for folder in folders {
            let folder_loaded = match folder {
                Ok(f) => {f}
                Err(e) => {
                    return Err(CustomError { err_type: ErrorType::FolderError, err_content: e.to_string() })
                }
            };


            let folder_path = folder_loaded.path();

            if folder_path.is_dir() {
                let table_name = folder_loaded.file_name().into_string().unwrap();
                reference.insert(table_name, folder_path.to_str().unwrap().to_string());
            }
        }

        Ok(
            Tables {
                reference: reference,
            }
        )
    }

    pub fn get_table<'a>(
        &self,
        table_name: &str,
        crypto_engine: &'a CryptoEngine,
    ) -> Result<Option<Table<'a>>, CustomError> {
        let file_path = match self.reference.get(table_name) {
            Some(p) => p,
            None => return Ok(None),
        };

        let mut table = Table {
            path: file_path.clone(),
            crypto_engine,
            columns: Vec::new(),
        };
        table.load_columns()?;

        Ok(Some(table))
    }
}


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
    columns: Vec<Column>
}

impl<'a> Table<'a> {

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
        F: Fn(PathBuf, &Args) -> Result<(), CustomError>,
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

            if file_path.is_file() && file_name.ends_with(".row") {
                //function must incorporate reading from path, else row-altering cases can not be treated
                match f(file_path, &args) {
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

    pub fn get_path(&self) -> String {
        return self.path.clone()
    }
}

