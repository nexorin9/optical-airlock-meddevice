"""设备导出 schema 校验层（光码回流台）。

负责对设备原始导出做首部字段校验、device_class 白名单控制与解析器分派。
本层不识别任何诊疗字段含义；遇到必填字段缺失或非法值必须抛错，禁止
swallow。所有异常都从本模块向上抛出，由 sender / receiver 主循环统一处理。
"""

from airlock.schema.base import (
    DEVICE_CLASS_WHITELIST,
    RequiredFields,
    SchemaFieldError,
    SchemaMetadataError,
    validate_metadata_header,
)

__all__ = [
    "DEVICE_CLASS_WHITELIST",
    "RequiredFields",
    "SchemaFieldError",
    "SchemaMetadataError",
    "validate_metadata_header",
]