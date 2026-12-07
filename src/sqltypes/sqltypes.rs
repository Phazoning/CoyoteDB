use std::vec;

use crate::errors::errors::{CustomError, ErrorType};

#[derive(Eq, PartialEq)]
pub enum SqlTypes {
    Int(u32),
    UInt8,
    UInt16,
    UInt32,
    UInt64,
    UInt128,
    UInt256,
    Float(u32),
    Double,
    Bool,
    Char(u32),
    Varchar,
    ISODate,
    ISODateTime,
    Timestamp,
}

//tags for each kind of avaliable datatype
const TAG_INT: u8 = 0;
const TAG_UINT8: u8 = 1;
const TAG_UINT16: u8 = 2;
const TAG_UINT32: u8 = 3;
const TAG_UINT64: u8 = 4;
const TAG_UINT128: u8 = 5;
const TAG_UINT256: u8 = 6;
const TAG_FLOAT: u8 = 7;
const TAG_DOUBLE: u8 = 8;
const TAG_BOOL: u8 = 9;
const TAG_CHAR: u8 = 10;
const TAG_VARCHAR: u8 = 11;
const TAG_ISODATE: u8 = 12;
const TAG_ISODATETIME: u8 = 13;
const TAG_TIMESTAMP: u8 = 14; 


impl SqlTypes {
    pub fn serialize(&self) -> Vec<u8> {
        match self {
            SqlTypes::Int(n) => Self::with_payload(TAG_INT, *n),
            SqlTypes::Float(n) => Self::with_payload(TAG_FLOAT, *n),
            SqlTypes::Char(n) => Self::with_payload(TAG_CHAR, *n),
            SqlTypes::UInt8 => vec![TAG_UINT8],
            SqlTypes::UInt16 => vec![TAG_UINT16],
            SqlTypes::UInt32 => vec![TAG_UINT32],
            SqlTypes::UInt64 => vec![TAG_UINT64],
            SqlTypes::UInt128 => vec![TAG_UINT128],
            SqlTypes::UInt256 => vec![TAG_UINT256],
            SqlTypes::Double => vec![TAG_DOUBLE],
            SqlTypes::Bool => vec![TAG_BOOL],
            SqlTypes::Varchar => vec![TAG_VARCHAR],
            SqlTypes::ISODate => vec![TAG_ISODATE],
            SqlTypes::ISODateTime => vec![TAG_ISODATETIME],
            SqlTypes::Timestamp => vec![TAG_TIMESTAMP],
        }
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, CustomError>{
        let tag = *data.first().ok_or_else(|| CustomError {
            err_type: ErrorType::SQLTypeError,
            err_content: "void data type".to_string(),
        })?;
        let ty = match tag {
            TAG_INT => return Self::read_payload(data).map(|n| SqlTypes::Int(n)),
            TAG_FLOAT => return Self::read_payload(data).map(|n| SqlTypes::Float(n)),
            TAG_CHAR => return Self::read_payload(data).map(|n| SqlTypes::Char(n)),
            TAG_UINT8 => SqlTypes::UInt8,
            TAG_UINT16 => SqlTypes::UInt16,
            TAG_UINT32 => SqlTypes::UInt32,
            TAG_UINT64 => SqlTypes::UInt64,
            TAG_UINT128 => SqlTypes::UInt128,
            TAG_UINT256 => SqlTypes::UInt256,
            TAG_DOUBLE => SqlTypes::Double,
            TAG_BOOL => SqlTypes::Bool,
            TAG_VARCHAR => SqlTypes::Varchar,
            TAG_ISODATE => SqlTypes::ISODate,
            TAG_ISODATETIME => SqlTypes::ISODateTime,
            TAG_TIMESTAMP => SqlTypes::Timestamp,
            _other => return Err(CustomError { err_type:ErrorType::SQLTypeError, err_content: "sql type not recognized".to_string()}),
        };

        Ok(ty)
    }

    fn with_payload(tag: u8, n: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(5);
        out.push(tag);
        out.extend_from_slice(&n.to_be_bytes());
        out
    }

    fn read_payload(data: &[u8]) -> Result<u32, CustomError> {
        let bytes: [u8; 4] = data
            .get(1..5)
            .ok_or_else(|| CustomError { err_type: ErrorType::SQLTypeError, err_content: "deserialization failed: payload could not be read".to_string()})?
            .try_into()
            .unwrap(); // the slice is exactly 4 bytes
        Ok(u32::from_be_bytes(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_path_option_int() {
        let option = SqlTypes::Int(0xFFFF);

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    #[test]
    fn full_path_option_uint8() {
        let option = SqlTypes::UInt8;

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    #[test]
    fn full_path_option_uint16() {
        let option = SqlTypes::UInt16;

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    
    #[test]
    fn full_path_option_32() {
        let option = SqlTypes::UInt32;

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    
    #[test]
    fn full_path_option_u64() {
        let option = SqlTypes::UInt64;

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    
    #[test]
    fn full_path_option_uint128() {
        let option = SqlTypes::UInt128;

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    
    #[test]
    fn full_path_option_256() {
        let option = SqlTypes::UInt256;

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    
    #[test]
    fn full_path_option_char() {
        let option = SqlTypes::Char(0xFFFF);

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    
    #[test]
    fn full_path_option_varchar() {
        let option = SqlTypes::Varchar;

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    #[test]
    fn full_path_option_float() {
        let option = SqlTypes::Float(0xFFFF);

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    
    #[test]
    fn full_path_option_double() {
        let option = SqlTypes::Double;

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    
    #[test]
    fn full_path_option_bool() {
        let option = SqlTypes::Bool;

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    
    #[test]
    fn full_path_option_isodate() {
        let option = SqlTypes::ISODate;

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    
    #[test]
    fn full_path_option_isodatetime() {
        let option = SqlTypes::ISODateTime;

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    
    #[test]
    fn full_path_option_timestamp() {
        let option = SqlTypes::Timestamp;

        let serialized = option.serialize();

        match SqlTypes::deserialize(&serialized) {
            Ok(poss_data) => {
                assert!(poss_data == option)
            }
            Err(e) => {
                println!("Could not deserialize, {}", e.err_content);
                panic!()
            }
        };
    }

    #[test]
    fn deserialize_sad_path(){
        let mut tag: Vec<u8> = Vec::new();
        tag.push(0xF);


        match SqlTypes::deserialize(&tag) {
            Ok(_) => {
                print!("Malformed tag recognized as true");
                panic!();
            }

            Err(_) => {}
        }
    }
}