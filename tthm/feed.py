from .models import Post


def post_feed(cursor):
    query = Post.objects.select_related("author").only("id", "text", "created_at", "author__username")
    if cursor:
        query = query.filter(pk__lt=cursor)
    posts = list(query[:26])
    return posts[:25], posts[24].pk if len(posts) > 25 else None
