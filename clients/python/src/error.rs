use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyTuple};
use teevm_core::ClientError;

/// Failure from a teeVM client call.
#[pyclass(extends = PyException, subclass, name = "TeevmError", module = "teevm")]
pub struct TeevmError;

#[pymethods]
impl TeevmError {
    #[new]
    #[pyo3(signature = (*_args, **_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Bound<'_, PyDict>>) -> Self {
        Self
    }
}

create_exception!(teevm, ArgumentError, TeevmError, "Rejected client argument.");
create_exception!(teevm, IdentityError, TeevmError, "Failure to build an identity.");
create_exception!(teevm, TransportError, TeevmError, "Transport or URL failure.");
create_exception!(teevm, DecodeError, TeevmError, "Candid encode or decode failed.");
create_exception!(teevm, CanisterError, TeevmError, "teeVM canister returned an error.");
create_exception!(teevm, LedgerError, TeevmError, "Ledger `balance_of` returned an error.");
create_exception!(teevm, SealError, TeevmError, "HPKE seal failure.");
create_exception!(teevm, VerificationError, TeevmError, "An offline check failed.");
create_exception!(
    teevm,
    BalanceRangeError,
    TeevmError,
    "Ledger balance did not fit in a signed 64-bit integer."
);

/// `prepare` failed. `encryption_key` is set when the canister returned a key.
#[pyclass(extends = TeevmError, name = "PrepareError", module = "teevm")]
pub struct PrepareError {
    message: String,
    #[pyo3(get)]
    encryption_key: Option<Vec<u8>>,
}

#[pymethods]
impl PrepareError {
    #[new]
    #[pyo3(signature = (message, encryption_key=None))]
    fn new(message: String, encryption_key: Option<Vec<u8>>) -> PyClassInitializer<Self> {
        PyClassInitializer::from(TeevmError).add_subclass(Self {
            message,
            encryption_key,
        })
    }

    fn __str__(&self) -> String {
        self.message.clone()
    }
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = module.py();
    module.add("TeevmError", py.get_type::<TeevmError>())?;
    module.add("ArgumentError", py.get_type::<ArgumentError>())?;
    module.add("IdentityError", py.get_type::<IdentityError>())?;
    module.add("TransportError", py.get_type::<TransportError>())?;
    module.add("DecodeError", py.get_type::<DecodeError>())?;
    module.add("CanisterError", py.get_type::<CanisterError>())?;
    module.add("PrepareError", py.get_type::<PrepareError>())?;
    module.add("LedgerError", py.get_type::<LedgerError>())?;
    module.add("SealError", py.get_type::<SealError>())?;
    module.add("VerificationError", py.get_type::<VerificationError>())?;
    module.add("BalanceRangeError", py.get_type::<BalanceRangeError>())?;
    py.get_type::<TeevmError>()
        .setattr("__doc__", "Failure from a teeVM client call.")?;
    py.get_type::<PrepareError>().setattr(
        "__doc__",
        "`prepare` failed. `encryption_key` is set when the canister returned a key.",
    )?;
    Ok(())
}

pub fn from_client(py: Python<'_>, error: ClientError) -> PyErr {
    match error {
        ClientError::Argument(inner) => ArgumentError::new_err(inner.to_string()),
        ClientError::Transport(message) => TransportError::new_err(message),
        ClientError::Decode => DecodeError::new_err("candid decode failed"),
        ClientError::Canister(inner) => CanisterError::new_err(inner.to_string()),
        ClientError::Prepare(inner) => prepare_error(py, inner),
        ClientError::Ledger(inner) => LedgerError::new_err(inner.to_string()),
        ClientError::Seal(inner) => SealError::new_err(inner.to_string()),
        ClientError::Verification(inner) => VerificationError::new_err(inner.to_string()),
        ClientError::BalanceRange => BalanceRangeError::new_err("balance does not fit in i64"),
    }
}

fn prepare_error(py: Python<'_>, error: teevm_core::PrepareError) -> PyErr {
    let message = error.error.to_string();
    let encryption_key = error.encryption_key.map(|bytes| bytes.into_vec());
    let init = PyClassInitializer::from(TeevmError).add_subclass(PrepareError {
        message: message.clone(),
        encryption_key,
    });
    match Bound::new(py, init) {
        Ok(instance) => {
            let _ = instance.setattr("args", (message,));
            PyErr::from_value(instance.into_any())
        }
        Err(fallback) => fallback,
    }
}

pub fn from_argument(error: teevm_core::ArgumentError) -> PyErr {
    ArgumentError::new_err(error.to_string())
}

pub fn identity_error(message: impl Into<String>) -> PyErr {
    IdentityError::new_err(message.into())
}
