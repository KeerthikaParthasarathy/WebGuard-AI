from .services import detect_broken_links

result = detect_broken_links(
    "https://www.wikipedia.org"
)

print(result)