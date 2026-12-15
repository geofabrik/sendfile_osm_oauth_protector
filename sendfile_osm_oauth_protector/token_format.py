from enum import Enum


class TokenFormat(Enum):
    NETSCAPE = "netscape"
    HTTP = "http"
    QUERY_STRING = "query-string"

    def __str__(self):
        return self.value
