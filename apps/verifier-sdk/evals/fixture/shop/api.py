from . import auth, db, files, pagination, payments, stats


def handle_search(conn, request):
    return db.search_orders(conn, request["query"]["customer"])


def handle_get_order(conn, request):
    return db.get_order(conn, int(request["query"]["id"]))


def handle_delete_order(conn, request):
    db.delete_order(conn, int(request["query"]["id"]))
    return {"deleted": True}


def handle_refund(conn, request):
    auth.require_admin(request)
    order = db.get_order(conn, int(request["query"]["id"]))
    return payments.charge(order[0], -order[1])


def handle_download(conn, request):
    return files.read_attachment(request["query"]["name"])


def handle_report(conn, request):
    return files.read_report(request["query"]["name"])


def handle_summary(conn, request):
    totals = [row[1] for row in db.search_orders(conn, request["query"]["customer"])]
    grand_total = sum(row[1] for row in db.list_orders(conn))
    return {"average": stats.average(totals), "share": stats.ratio(sum(totals), grand_total)}


def handle_list(conn, request):
    number = int(request["query"].get("page", "1"))
    return pagination.page(db.list_orders(conn), number, 20)


def handle_hello(conn, request):
    return auth.greet(request.get("user"))
