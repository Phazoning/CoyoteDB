#[derive(Debug)]
pub enum ErrorType {
    TpmCommandError,
    TpmAuthError,
    PlatformError,
    QuerySyntaxError,
    QueryExecutionError,
    WrittingError,
    ReadingError,
    TPMError,
    FileError,
    FolderError,
    EnvError,
    TableNotFoundError,
    TableAlreadyExists,
    TableKeyNotfoundError,
    TableKeyAlreadyExists,
    SQLTypeError,
    ParsingCryptoKeyError,
    IndexOutOfRange,
    TagNotAllowed,
    NoConstraintsSetError,
}

#[derive(Debug)]
pub struct CustomError {
    pub err_type: ErrorType,
    pub err_content: String,
}
