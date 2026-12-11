"""Example: a fortunes-style page from record rows.

Builds a list of :class:`TemplateRecord`, sorts it, and renders it with
a ``{% for f in fortunes %}`` loop that reads named fields. Field values
are HTML-escaped by default; the page is appended to a caller-owned
``List[UInt8]`` with ``Template.render_into``.

Pure construction -- no live network.

Run:
    pixi run example-template-records
"""

from flare.http.template import Template, TemplateContext, TemplateRecord


def _fields() -> List[String]:
    var names = List[String]()
    names.append(String("id"))
    names.append(String("message"))
    return names^


def _fortune(id: String, message: String) -> TemplateRecord:
    var row = TemplateRecord()
    row.set(String("id"), id)
    row.set(String("message"), message)
    return row^


def main() raises:
    print("=== flare: template records ===")
    print()

    var template = Template.compile(
        String(
            "<table>"
            "{% for f in fortunes %}"
            "<tr><td>{{ f.id }}</td><td>{{ f.message }}</td></tr>"
            "{% endfor %}"
            "</table>"
        ),
        _fields(),
    )

    var rows = List[TemplateRecord]()
    rows.append(_fortune(String("12"), String("<script>alert('x')</script>")))
    rows.append(_fortune(String("7"), String("Apple pie")))
    rows.append(_fortune(String("3"), String('Lemon & "lime"')))

    # Callers sort their query result before rendering; the engine keeps
    # no ordering state of its own.
    for i in range(1, len(rows)):
        var j = i
        while (
            j > 0 and rows[j].fields["message"] < rows[j - 1].fields["message"]
        ):
            var held = rows[j].copy()
            rows[j] = rows[j - 1].copy()
            rows[j - 1] = held^
            j -= 1

    var ctx = TemplateContext()
    ctx.set_records(String("fortunes"), rows)

    var page = List[UInt8]()
    template.render_into(ctx, page)
    print(String(unsafe_from_utf8=Span[UInt8, _](page)))
