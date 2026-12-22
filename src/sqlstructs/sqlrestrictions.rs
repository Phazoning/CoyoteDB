
use crate::{errors::errors::CustomError};

use super::sqltypes::SqlTypes;
use crate::database::row::Row;
use crate::errors::errors::*;

pub trait SqlRestriction {
    fn check(&self, row: &Row) -> Result<bool, CustomError>;
}

pub enum RestrictionType{
    Equal,
    NEqual,
    LessThan,
    LessOrEqualThan,
    MoreThan,
    MoreOrEqualThan,
    In,
    NIn,
}

pub enum LogicRestrictionType{
    Or,
    Xor,
    And,
    Xand
}

pub struct SingleFieldRestriction {
    field: usize,
    restriction_type: RestrictionType,
    value: Vec<u8>
}

impl SqlRestriction for SingleFieldRestriction {
    fn check(&self, row: &Row) -> Result<bool, CustomError> {
        let ret: bool;
        let target_field = match row.get_column_value(self.field){
            Ok(f) => f,
            Err(e) => return Err(e)
        };
        let target_column = match row.get_column(self.field){
            Ok(c) => c,
            Err(e) => return Err(e)
        };

        match &self.restriction_type {
            RestrictionType::Equal => {
                ret = target_field == self.value
            }

            RestrictionType::NEqual => {
                ret = target_field != self.value
            }

            RestrictionType::LessThan => {
                match target_column.get_data_type() {
                    SqlTypes::UInt256 => {
                        let t = (
                            u128::from_be_bytes(target_field[0..16].try_into().unwrap()),
                            u128::from_be_bytes(target_field[16..32].try_into().unwrap()),
                        );
                        let v = (
                            u128::from_be_bytes(self.value[0..16].try_into().unwrap()),
                            u128::from_be_bytes(self.value[16..32].try_into().unwrap()),
                        );
                        ret = t < v;
                    }
                    SqlTypes::UInt128 => {
                        ret = u128::from_be_bytes(target_field[0..16].try_into().unwrap()) < u128::from_be_bytes(self.value[0..16].try_into().unwrap())
                    }
                    SqlTypes::UInt64 => {
                        ret = u64::from_be_bytes(target_field[0..8].try_into().unwrap()) < u64::from_be_bytes(self.value[0..8].try_into().unwrap())
                    }
                    SqlTypes::UInt32 => {
                        ret = u32::from_be_bytes(target_field[0..4].try_into().unwrap()) < u32::from_be_bytes(self.value[0..4].try_into().unwrap())
                    }
                    SqlTypes::UInt16 => {
                        ret = u16::from_be_bytes(target_field[0..2].try_into().unwrap()) < u16::from_be_bytes(self.value[0..2].try_into().unwrap())
                    }
                    SqlTypes::UInt8 => {
                        ret = target_field[0] < self.value[0]
                    }
                    SqlTypes::Int(s) => {
                        let t_loaded = match SingleFieldRestriction::load_int(&target_field, *s){
                            Ok(i) => i,
                            Err(e) => return Err(e)
                        };
                        let v_loaded = match SingleFieldRestriction::load_int(&self.value, *s){
                            Ok(i) => i,
                            Err(e) => return Err(e)
                        };

                        ret = t_loaded < v_loaded
                    }
                    SqlTypes::Float(s) => {
                        let t_float = match SingleFieldRestriction::load_float(&target_field, *s) {
                            Ok(f) => f,
                            Err(e) => return Err(e)
                        };

                        let v_float = match SingleFieldRestriction::load_float(&self.value, *s) {
                            Ok(f) => f,
                            Err(e) => return Err(e)
                        };

                        ret = t_float < v_float
                    }
                    SqlTypes::Bool => {
                        ret = target_field[0] == 0 && self.value[0] == 1
                    }
                    SqlTypes::Varchar => {
                        let t_str = String::from_utf8(target_field);
                        let v_str = String::from_utf8(self.value.clone());

                        ret = t_str.iter().len() < v_str.iter().len()
                    }
                    SqlTypes::Char(_) => {
                        ret = false
                    }
                    SqlTypes::Timestamp => {
                        let t_u32 = u32::from_be_bytes(target_field[0..8].try_into().unwrap());
                        let v_u32 = u32::from_be_bytes(self.value[0..8].try_into().unwrap());
                        
                        ret = t_u32 < v_u32
                    }

                    _ => {
                        ret = false
                    }

                }
            }

            RestrictionType::LessOrEqualThan => {
                match target_column.get_data_type() {
                    SqlTypes::UInt256 => {
                        let t = (
                            u128::from_be_bytes(target_field[0..16].try_into().unwrap()),
                            u128::from_be_bytes(target_field[16..32].try_into().unwrap()),
                        );
                        let v = (
                            u128::from_be_bytes(self.value[0..16].try_into().unwrap()),
                            u128::from_be_bytes(self.value[16..32].try_into().unwrap()),
                        );
                        ret = t <= v;
                    }
                    SqlTypes::UInt128 => {
                        ret = u128::from_be_bytes(target_field[0..16].try_into().unwrap()) <= u128::from_be_bytes(self.value[0..16].try_into().unwrap())
                    }
                    SqlTypes::UInt64 => {
                        ret = u64::from_be_bytes(target_field[0..8].try_into().unwrap()) <= u64::from_be_bytes(self.value[0..8].try_into().unwrap())
                    }
                    SqlTypes::UInt32 => {
                        ret = u32::from_be_bytes(target_field[0..4].try_into().unwrap()) <= u32::from_be_bytes(self.value[0..4].try_into().unwrap())
                    }
                    SqlTypes::UInt16 => {
                        ret = u16::from_be_bytes(target_field[0..2].try_into().unwrap()) <= u16::from_be_bytes(self.value[0..2].try_into().unwrap())
                    }
                    SqlTypes::UInt8 => {
                        ret = target_field[0] <= self.value[0]
                    }
                    SqlTypes::Int(s) => {
                        let t_loaded = match SingleFieldRestriction::load_int(&target_field, *s){
                            Ok(i) => i,
                            Err(e) => return Err(e)
                        };
                        let v_loaded = match SingleFieldRestriction::load_int(&self.value, *s){
                            Ok(i) => i,
                            Err(e) => return Err(e)
                        };

                        ret = t_loaded <= v_loaded
                    }
                    SqlTypes::Float(s) => {
                        let t_float = match SingleFieldRestriction::load_float(&target_field, *s) {
                            Ok(f) => f,
                            Err(e) => return Err(e)
                        };

                        let v_float = match SingleFieldRestriction::load_float(&self.value, *s) {
                            Ok(f) => f,
                            Err(e) => return Err(e)
                        };

                        ret = t_float <= v_float
                    }
                    SqlTypes::Bool => {
                        ret = (target_field[0] == 0 && self.value[0] == 1) || (target_field[0] == self.value[0])
                    }
                    SqlTypes::Varchar => {
                        let t_str = String::from_utf8(target_field);
                        let v_str = String::from_utf8(self.value.clone());

                        ret = t_str.iter().len() <= v_str.iter().len()
                    }
                    SqlTypes::Char(_) => {
                        ret = true
                    }
                    SqlTypes::Timestamp => {
                        let t_u32 = u32::from_be_bytes(target_field[0..8].try_into().unwrap());
                        let v_u32 = u32::from_be_bytes(self.value[0..8].try_into().unwrap());
                        
                        ret = t_u32 <= v_u32
                    }

                    _ => {
                        ret = false
                    }

                }
            }

            RestrictionType::MoreThan => {
                match target_column.get_data_type() {
                    SqlTypes::UInt256 => {
                        let t = (
                            u128::from_be_bytes(target_field[0..16].try_into().unwrap()),
                            u128::from_be_bytes(target_field[16..32].try_into().unwrap()),
                        );
                        let v = (
                            u128::from_be_bytes(self.value[0..16].try_into().unwrap()),
                            u128::from_be_bytes(self.value[16..32].try_into().unwrap()),
                        );
                        ret = t > v;
                    }
                    SqlTypes::UInt128 => {
                        ret = u128::from_be_bytes(target_field[0..16].try_into().unwrap()) > u128::from_be_bytes(self.value[0..16].try_into().unwrap())
                    }
                    SqlTypes::UInt64 => {
                        ret = u64::from_be_bytes(target_field[0..8].try_into().unwrap()) > u64::from_be_bytes(self.value[0..8].try_into().unwrap())
                    }
                    SqlTypes::UInt32 => {
                        ret = u32::from_be_bytes(target_field[0..4].try_into().unwrap()) > u32::from_be_bytes(self.value[0..4].try_into().unwrap())
                    }
                    SqlTypes::UInt16 => {
                        ret = u16::from_be_bytes(target_field[0..2].try_into().unwrap()) > u16::from_be_bytes(self.value[0..2].try_into().unwrap())
                    }
                    SqlTypes::UInt8 => {
                        ret = target_field[0] > self.value[0]
                    }
                    SqlTypes::Int(s) => {
                        let t_loaded = match SingleFieldRestriction::load_int(&target_field, *s){
                            Ok(i) => i,
                            Err(e) => return Err(e)
                        };
                        let v_loaded = match SingleFieldRestriction::load_int(&self.value, *s){
                            Ok(i) => i,
                            Err(e) => return Err(e)
                        };

                        ret = t_loaded > v_loaded
                    }
                    SqlTypes::Float(s) => {
                        let t_float = match SingleFieldRestriction::load_float(&target_field, *s) {
                            Ok(f) => f,
                            Err(e) => return Err(e)
                        };

                        let v_float = match SingleFieldRestriction::load_float(&self.value, *s) {
                            Ok(f) => f,
                            Err(e) => return Err(e)
                        };

                        ret = t_float > v_float
                    }
                    SqlTypes::Bool => {
                        ret = target_field[0] == 1 && self.value[0] == 0
                    }
                    SqlTypes::Varchar => {
                        let t_str = String::from_utf8(target_field);
                        let v_str = String::from_utf8(self.value.clone());

                        ret = t_str.iter().len() > v_str.iter().len()
                    }
                    SqlTypes::Char(_) => {
                        ret = false
                    }
                    SqlTypes::Timestamp => {
                        let t_u32 = u32::from_be_bytes(target_field[0..8].try_into().unwrap());
                        let v_u32 = u32::from_be_bytes(self.value[0..8].try_into().unwrap());
                        
                        ret = t_u32 > v_u32
                    }

                    _ => {
                        ret = false
                    }

                }
            }
            RestrictionType::MoreOrEqualThan => {
                match target_column.get_data_type() {
                    SqlTypes::UInt256 => {
                        let t = (
                            u128::from_be_bytes(target_field[0..16].try_into().unwrap()),
                            u128::from_be_bytes(target_field[16..32].try_into().unwrap()),
                        );
                        let v = (
                            u128::from_be_bytes(self.value[0..16].try_into().unwrap()),
                            u128::from_be_bytes(self.value[16..32].try_into().unwrap()),
                        );
                        ret = t >= v;
                    }
                    SqlTypes::UInt128 => {
                        ret = u128::from_be_bytes(target_field[0..16].try_into().unwrap()) >= u128::from_be_bytes(self.value[0..16].try_into().unwrap())
                    }
                    SqlTypes::UInt64 => {
                        ret = u64::from_be_bytes(target_field[0..8].try_into().unwrap()) >= u64::from_be_bytes(self.value[0..8].try_into().unwrap())
                    }
                    SqlTypes::UInt32 => {
                        ret = u32::from_be_bytes(target_field[0..4].try_into().unwrap()) >= u32::from_be_bytes(self.value[0..4].try_into().unwrap())
                    }
                    SqlTypes::UInt16 => {
                        ret = u16::from_be_bytes(target_field[0..2].try_into().unwrap()) >= u16::from_be_bytes(self.value[0..2].try_into().unwrap())
                    }
                    SqlTypes::UInt8 => {
                        ret = target_field[0] >= self.value[0]
                    }
                    SqlTypes::Int(s) => {
                        let t_loaded = match SingleFieldRestriction::load_int(&target_field, *s){
                            Ok(i) => i,
                            Err(e) => return Err(e)
                        };
                        let v_loaded = match SingleFieldRestriction::load_int(&self.value, *s){
                            Ok(i) => i,
                            Err(e) => return Err(e)
                        };

                        ret = t_loaded >= v_loaded
                    }
                    SqlTypes::Float(s) => {
                        let t_float = match SingleFieldRestriction::load_float(&target_field, *s) {
                            Ok(f) => f,
                            Err(e) => return Err(e)
                        };

                        let v_float = match SingleFieldRestriction::load_float(&self.value, *s) {
                            Ok(f) => f,
                            Err(e) => return Err(e)
                        };

                        ret = t_float >= v_float
                    }
                    SqlTypes::Bool => {
                        ret = (target_field[0] == 1 && self.value[0] == 0) || (target_field[0] == self.value[0])
                    }
                    SqlTypes::Varchar => {
                        let t_str = String::from_utf8(target_field);
                        let v_str = String::from_utf8(self.value.clone());

                        ret = t_str.iter().len() < v_str.iter().len()
                    }
                    SqlTypes::Char(_) => {
                        ret = true
                    }
                    SqlTypes::Timestamp => {
                        let t_u32 = u32::from_be_bytes(target_field[0..8].try_into().unwrap());
                        let v_u32 = u32::from_be_bytes(self.value[0..8].try_into().unwrap());
                        
                        ret = t_u32 >= v_u32
                    }

                    _ => {
                        ret = false
                    }

                }
            }

            RestrictionType::In => {
                match target_column.get_data_type() {
                    SqlTypes::Char(s) => {
                        let t_char = match SingleFieldRestriction::load_char(&target_field, *s) {
                            Ok(c) => c,
                            Err(e) => return Err(e)
                        };

                        let v_char = match SingleFieldRestriction::load_char(&self.value, *s){
                            Ok(c) => c,
                            Err(e) => return Err(e)
                        };

                        ret = v_char.contains(&t_char);
                    }

                    _ => {
                        ret = false
                    }
                }
            }

            RestrictionType::NIn => {
                match target_column.get_data_type() {
                    SqlTypes::Char(s) => {
                        let t_char = match SingleFieldRestriction::load_char(&target_field, *s) {
                            Ok(c) => c,
                            Err(e) => return Err(e)
                        };

                        let v_char = match SingleFieldRestriction::load_char(&self.value, *s){
                            Ok(c) => c,
                            Err(e) => return Err(e)
                        };

                        ret = !v_char.contains(&t_char)
                    }

                    _ => {
                        ret = false
                    }
                }
            }
        }
        

        return Ok(ret)
    }
}

impl SingleFieldRestriction {
    pub fn load_int(value: &[u8], size: u32) -> Result<i128, CustomError> {
        let n = size as usize;
        if n == 0 || n > 16 {
            return Err(CustomError {
                err_type: ErrorType::SQLTypeError,
                err_content: format!("unsupported integer size {n}"),
            });
        }

        let field = value.get(0..n).ok_or_else(|| CustomError {
            err_type: ErrorType::SQLTypeError,
            err_content: "field shorter than its declared size".to_string(),
        })?;

        // Fill with 0xFF if the sign bit is set (negative), otherwise 0x00
        let mut buf = if field[0] & 0x80 != 0 { [0xFFu8; 16] } else { [0u8; 16] };
        buf[16 - n..].copy_from_slice(field);
        Ok(i128::from_be_bytes(buf))
    }

    pub fn load_float(bytes: &[u8], size: u32) -> Result<f64, CustomError> {
        match size {
            4 => {
                let arr: [u8; 4] = bytes.get(0..4)
                    .ok_or_else(|| CustomError {
                        err_type: ErrorType::SQLTypeError,
                        err_content: "float field shorter than 4 bytes".to_string(),
                    })?
                    .try_into()
                    .unwrap(); // the slice is exactly 4 bytes
                Ok(f32::from_be_bytes(arr) as f64)
            }
            8 => {
                let arr: [u8; 8] = bytes.get(0..8)
                    .ok_or_else(|| CustomError {
                        err_type: ErrorType::SQLTypeError,
                        err_content: "float field shorter than 8 bytes".to_string(),
                    })?
                    .try_into()
                    .unwrap(); // the slice is exactly 8 bytes
                Ok(f64::from_be_bytes(arr))
            }
            other => Err(CustomError {
                err_type: ErrorType::SQLTypeError,
                err_content: format!("unsupported float size {other}"),
            }),
        }
    }

    fn load_char(bytes: &[u8], size: u32) -> Result<String, CustomError> {
    let n = size as usize;

    let field = bytes.get(0..n).ok_or_else(|| CustomError {
        err_type: ErrorType::SQLTypeError,
        err_content: "char field shorter than its declared size".to_string(),
    })?;

    // Drop the padding. Zero padding is assumed; use b' ' and trim the end instead if you pad with spaces.
    let end = field.iter().position(|&b| b == 0).unwrap_or(n);

    String::from_utf8(field[..end].to_vec()).map_err(|e| CustomError {
        err_type: ErrorType::SQLTypeError,
        err_content: e.to_string(),
        })
    }
}

pub struct VectorFieldRestriction {
    field: usize,
    restriction_type: RestrictionType,
    value: Vec<Vec<u8>>
}

impl SqlRestriction for VectorFieldRestriction {
    fn check(&self, row: &Row) -> Result<bool, CustomError> {
        let ret: bool;

        let t_value = match row.get_column_value(self.field) {
            Ok(v) => v,
            Err(e) => return Err(e)
        };

        match self.restriction_type {
            RestrictionType::In => {
                ret = self.value.contains(&t_value)
            }

            RestrictionType::NIn => {
                ret = !self.value.contains(&t_value)
            }

            _ => {
                ret = false
            }
        }

        return Ok(ret)
    }
}

pub struct LogicGateRestriction {
    restriction_type: LogicRestrictionType,
    restrictions: Vec<Box<dyn SqlRestriction>>
}

impl SqlRestriction for LogicGateRestriction {
    fn check(&self, row: &Row) -> Result<bool, CustomError> {
        let ret: bool;


        match self.restriction_type {
            LogicRestrictionType::And => {
                let mut temp = true;

                for r in &self.restrictions {
                    match r.check(row) {
                        Ok(b) => temp = b && temp,
                        Err(e) => return Err(e) 
                    }
                }

                ret = temp
            }

            LogicRestrictionType::Xand => {
                let mut counts: Vec<bool> = Vec::new();

                for r in &self.restrictions {
                    match r.check(row) {
                        Ok(b) => counts.push(b),
                        Err(e) => return Err(e) 
                    }
                }

                ret = (counts.iter().filter(|&n| *n == true).count() == counts.len()) || (counts.iter().filter(|&n| *n == false).count() == counts.len())
            }
            LogicRestrictionType::Or => {
                let mut temp = true;

                for r in &self.restrictions {
                    match r.check(row) {
                        Ok(b) => temp = temp || b,
                        Err(e) => return Err(e)
                    }
                }

                ret = temp
            }
            LogicRestrictionType::Xor => {
                let mut counts: Vec<bool> = Vec::new();

                for r in &self.restrictions {
                    match r.check(row) {
                        Ok(b) => counts.push(b),
                        Err(e) => return Err(e) 
                    }
                }

                ret = counts.iter().filter(|&n| *n == true).count() < counts.len()
            }
        }

        return Ok(ret)
    }
}

pub struct LogicNotRestriction{
    restriction: Box<dyn SqlRestriction>
}

impl SqlRestriction for LogicNotRestriction {
    fn check(&self, row: &Row) -> Result<bool, CustomError> {
        match self.restriction.check(&row) {
            Ok(b) => Ok(!b),
            Err(e) => Err(e)
        }
    }
}