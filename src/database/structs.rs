use std::fs::{read, write, remove_dir_all, read_dir};
use crate::errors::errors::{CustomError, ErrorType};
use crate::sqlstructs::sqltypes::SqlTypes;
use crate::sqlstructs::sqlrestrictions::SqlRestriction;
use crate::crypto_engine::engine::CryptoEngine;
use super::row::Row;

pub struct Column {
    pub name: String,
    pub data_type: SqlTypes,
    pub constraints: Vec<ConstraintType>
}

impl Column{
    pub fn new(name: String, dtype: SqlTypes, cons: Vec<ConstraintType>) -> Self{
        return Self{name: name, data_type: dtype, constraints: cons}
    }

    pub fn get_data_type(&self) -> &SqlTypes {
        return &self.data_type
    }

    pub fn read_columns_from_file(path: String) -> Result<Vec<Column>, CustomError>{
        let mut columns: Vec<Column> = Vec::new();

        let mut file = match read(format!("{}/{}", path, ".columnFile")) {
            Ok(f) => {f}
            Err(e) => {return Err(CustomError{err_type: ErrorType::FileError, err_content: format!("Unable to read columns file {}: {}", path, e.to_string())})}
        };

        while file.len() > 0 {
            let cname_len = u16::from_be_bytes([file[0], file[1]]) as usize;
            let cname = String::from_utf8_lossy(&file[2..2+cname_len]).to_string();

            file.drain(0..2 + cname_len);

            let ctype_len = u32::from_be_bytes(file[0..4].try_into().unwrap()) as usize;
            let ctype = match SqlTypes::deserialize(&file[4..4+ ctype_len]){
                Ok(t) => {t}
                Err(e) => {return Err(e)}
            };

            file.drain(0..4+ctype_len);

            let mut constraints = file[0];

            if constraints == 0 {
                return Err(CustomError { err_type: ErrorType::NoConstraintsSetError, err_content: format!("No constraints set for this table") })
            }

            file.drain(0..1);

            let mut cons_vec: Vec<ConstraintType> = Vec::new();

            while constraints > 0 {
                let constraint = match ConstraintType::deserialize(&mut file){
                    Ok(c) => c,
                    Err(e) => return Err(e)
                };

                cons_vec.push(constraint);
                constraints -= 1;
            }

            columns.push(Column{name: cname, data_type: ctype, constraints: cons_vec});
        }

        return Ok(columns)
    }

    pub fn write_columns_to_file(cols: &Vec<Column>, file: String) -> Result<(), CustomError> {
        let mut byte_buffer: Vec<u8> = Vec::new();

        for c in cols {
            let n_bytes = c.name.as_bytes();
            let t_bytes = c.data_type.serialize();
            
            let mut rs_bytes: Vec<u8> = Vec::new();

            for r in &c.constraints {
                rs_bytes.extend(r.serialize());
            }

            byte_buffer.extend((n_bytes.len() as u16).to_be_bytes());
            byte_buffer.extend(n_bytes);
            byte_buffer.extend((t_bytes.len() as u32).to_be_bytes());
            byte_buffer.extend(t_bytes);
            byte_buffer.push(c.constraints.len() as u8);
            byte_buffer.extend(rs_bytes);
        } 

        match write(file, byte_buffer) {
            Ok(_) => {Ok(())},
            Err(e) => Err(CustomError{err_type: ErrorType::FileError, err_content: e.to_string()})
        }
    }
}

const TAG_PKEY: u8 = 0x0;
const TAG_FKEY: u8 = 0x1;
const TAG_UNIQUE: u8 = 0x2;
const TAG_NNULL: u8 = 0x3;
const TAG_NONE: u8 = 0x4;

#[derive(Eq, PartialEq)]
pub enum ConstraintType {
    PrimaryKey,
    ForeignKey(String, String),
    Unique,
    NonNull,
    Nihil
}

impl ConstraintType {
    pub fn serialize(&self) -> Vec<u8>{
        match self {
            ConstraintType::PrimaryKey => {
                vec![TAG_PKEY]
            }

            ConstraintType::Unique => {
                vec![TAG_UNIQUE]
            }

            ConstraintType::NonNull => {
                vec![TAG_NNULL]
            }

            ConstraintType::Nihil => {
                vec![TAG_NONE]
            }

            ConstraintType::ForeignKey(t, f) => {
                let mut info: Vec<u8> = Vec::new();

                info.extend(vec![TAG_FKEY]);

                info.extend_from_slice(&(t.len() as u32).to_be_bytes());
                info.extend_from_slice(t.as_bytes());
                info.extend_from_slice(&(f.len() as u32).to_be_bytes());
                info.extend_from_slice(f.as_bytes());

                info
            }
        }
    }

    pub fn deserialize(bytes: &mut Vec<u8>) -> Result<Self, CustomError> {
        let tag = bytes[0];

        match tag {
            0x0 => {
                bytes.drain(0..1);
                Ok(ConstraintType::PrimaryKey)
            },
            0x1 => {
                let t_size = u32::from_be_bytes(bytes[1..5].try_into().unwrap()) as usize;
                let t_str = String::from_utf8(bytes[5..5+t_size].to_vec()).map_err(|e| e).unwrap();

                let f_size = u32::from_be_bytes(bytes[5+t_size..9+t_size].try_into().unwrap()) as usize;
                let f_str = String::from_utf8(bytes[9+t_size..9+t_size+f_size].to_vec()).map_err(|e| e).unwrap();

                bytes.drain(0..t_size+f_size);
                Ok(ConstraintType::ForeignKey(t_str, f_str))
            },
            0x2 => {
                bytes.drain(0..1);
                Ok(ConstraintType::Unique)
            },
            0x3 => {
                bytes.drain(0..1);
                Ok(ConstraintType::NonNull)
            },
            0x4 => {
                bytes.drain(0..1);
                Ok(ConstraintType::Nihil)
            },
            _ => Err(CustomError { err_type: ErrorType::TagNotAllowed, err_content: format!("Tag {} not allowed for database type", tag)})

        }
    }
}

pub struct SetField{
    pub field: String,
    pub value: Vec<u8>
}





#[cfg(test)]
mod tests {
use super::*;
    use defer_rs::{defer};
    use std::io::Error;
    use std::fs::{remove_file, write};

    fn create_columns_file() -> Result<String, Error> {
        let mut t_cols: Vec<u8> = Vec::new();
        let id_col = "id";
        let col_type = SqlTypes::Int(4).serialize();
        let file_path = "/tpm/.testKeys";

        defer!(remove_file(&file_path));

        t_cols.extend(u16::to_be_bytes(id_col.len() as u16));
        t_cols.extend(id_col.bytes());
        t_cols.extend(u32::to_be_bytes(col_type.len() as u32));
        t_cols.extend(col_type);
        t_cols.extend(ConstraintType::Nihil.serialize());

        match write(file_path, t_cols){
            Ok(_) => Ok(String::from(file_path)),
            Err(e) => {
                Err(e)
            }
        }
    }

    fn create_sample_columns() -> Vec<Column> {
        let mut c_0_cons: Vec<ConstraintType> = Vec::new();
        c_0_cons.push(ConstraintType::Nihil);
        let mut c: Vec<Column> = Vec::new();

        c.push(Column { name: "test".to_string(), data_type: SqlTypes::UInt8, constraints: c_0_cons});
        return  c;
    }

     //Column tests
    #[test]
    fn read_from_file_test(){
        let file = match create_columns_file(){
            Ok(f) => f,
            Err(e) => {
                panic!("Unable to create columns file, error: {}", e.to_string())
            }
        };

        defer!(remove_file(&file).unwrap());


        //Note: the original uses a format! macro with a reference to the path to fetch the file, no such thing exists here
        let _ = match Column::read_columns_from_file(file.clone()){
            Ok(_) => {},
            Err(e) => {
                panic!("Unable to read columns from file, {}", e.err_content)
            }
        };
    }

    #[test]
    pub fn write_columns_to_file_test(){

        let file_path = "/tpm/.cols".to_string();

        defer!(remove_file(&file_path).unwrap());

        let columns = create_sample_columns();

        match Column::write_columns_to_file(&columns, file_path.clone()) {
            Ok(_) => {},
            Err(e) => {
                panic!("Error while writing columns to file: {}", e.err_content)
            }
        }
    }

    
}