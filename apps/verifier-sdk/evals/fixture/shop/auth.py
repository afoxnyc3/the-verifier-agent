def require_admin(request):
    user = request.get("user")
    if user is None or user.get("role") != "admin":
        raise PermissionError("admin only")


def greet(user):
    if user is None:
        return "Hello, guest"
    return "Hello, " + user["name"]
