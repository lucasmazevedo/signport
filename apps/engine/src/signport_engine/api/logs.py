# SPDX-License-Identifier: AGPL-3.0-or-later
"""The format of log records in the HTTP process and in its isolated workers, which share one stderr.

A library may name a certificate holder inside a message or a traceback. Only the Engine's own
records are written with their content; of any other record (uvicorn's and Python warnings
included) only the logger, level and exception class are.
"""

import json
import logging


class JsonLines(logging.Formatter):
    FIELDS = (
        "correlation_id",
        "method",
        "route",
        "status",
        "duration_ms",
        "error_code",
        "error_type",
        "schema",
    )

    def format(self, record: logging.LogRecord) -> str:
        doc: dict[str, object] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname.lower(),
        }
        if record.name == "signport_engine" or record.name.startswith("signport_engine."):
            doc["event"] = record.getMessage()
            for name in self.FIELDS:
                if hasattr(record, name):
                    doc[name] = getattr(record, name)
        else:
            # Never read the message, arguments or extras of a record the Engine did not write.
            doc["event"] = "third_party_record"
            doc["logger"] = record.name
            if record.exc_info and record.exc_info[0]:
                doc["error_type"] = record.exc_info[0].__name__
        return json.dumps(doc, separators=(",", ":"))
