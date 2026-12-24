from . import api

ROUTES = {
    "/orders/search": api.handle_search,
    "/orders/get": api.handle_get_order,
    "/orders/delete": api.handle_delete_order,
    "/orders/refund": api.handle_refund,
    "/orders/summary": api.handle_summary,
    "/orders/list": api.handle_list,
    "/files/download": api.handle_download,
    "/files/report": api.handle_report,
    "/hello": api.handle_hello,
}


def dispatch(conn, path, request):
    return ROUTES[path](conn, request)
