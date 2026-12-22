use std::collections::HashMap;

use CoyoteDB::errors::errors::CustomError;

pub enum OpLevels {
    Table,
    Database
}

pub trait Query {}

pub enum DatabaseQueryTypes{
    CreateTable,
    DropTable,
    AlterColumn,
}

impl Query for DatabaseQueryTypes{}

pub enum TableQueryTypes{
    Insert,
    Drop,
    Update,
    Select
}

impl Query for TableQueryTypes{}

pub trait SQLParameters{
    fn check(&self) -> bool;
    fn execute(&self) -> Result<(), CustomError>;
}

pub struct CreateTableParameters{
    pub parameters: HashMap<String, String>
}

impl SQLParameters for CreateTableParameters{
    fn check(&self) -> bool {
        true
    }

    fn execute(&self) -> Result<(), CustomError> {
        return Ok(())
    }
}

pub struct DeleteTableParameters {
    pub table: String
}

impl SQLParameters for DeleteTableParameters {
    fn check(&self) -> bool {
        true
    }

    fn execute(&self) -> Result<(), CustomError> {
        return Ok(())
    }
}

pub struct QueryStruct{
    level: OpLevels,
    query_kind: Box<dyn Query>,
    parameters: Box<dyn SQLParameters>,
    table: String
}

impl QueryStruct{
    pub fn new_from_parameters(level: OpLevels, query_kind: Box<dyn Query>, parameters: Box<dyn SQLParameters>, table: String) -> Self {
        return QueryStruct{ level, query_kind, parameters, table}
    }
}