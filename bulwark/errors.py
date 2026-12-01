"""Error type for the Bulwark server."""


class BulwarkError(Exception):
    """Raised for bad arguments and unusable inputs."""

    def __init__(self, message):
        super().__init__(message)
        self.message = message
