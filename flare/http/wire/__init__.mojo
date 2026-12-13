"""``flare.http.wire`` -- neutral wire-shape types shared by every HTTP wire."""

from flare.http.request import Request, Method
from flare.http.request_body import BodyPipe
from flare.http.response import Response, Status
from flare.http.headers import (
    HeaderMap,
    HeaderInjectionError,
    trailer_field_allowed,
)
