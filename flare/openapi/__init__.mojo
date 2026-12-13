"""``flare.openapi`` — OpenAPI 3.1 spec data model + JSON emitter."""

from .spec import (
    OpenApiInfo,
    OpenApiOperation,
    OpenApiPath,
    OpenApiParameter,
    OpenApiResponse,
    OpenApiSpec,
    emit_openapi_json,
)
from .from_router import spec_from_router
