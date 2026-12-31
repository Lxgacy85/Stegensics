"""Application error types that map to API error responses."""

from __future__ import annotations


class StegensicsError(Exception):
    """Base error with an API error code and HTTP status."""

    code = "internal_error"
    status_code = 500

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class InvalidInputError(StegensicsError):
    code = "validation_error"
    status_code = 400


class EmptyFileError(StegensicsError):
    code = "empty_file"
    status_code = 400


class FileTooLargeError(StegensicsError):
    code = "file_too_large"
    status_code = 413


class NotFoundError(StegensicsError):
    code = "not_found"
    status_code = 404
