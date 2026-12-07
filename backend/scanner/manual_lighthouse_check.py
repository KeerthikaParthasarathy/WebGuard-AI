from .lighthouse_service import run_lighthouse

result = run_lighthouse(
    "https://www.wikipedia.org"
)

print("\nWEBGUARD AI - AUTOMATED LIGHTHOUSE REPORT")
print("=" * 45)

for key, value in result.items():
    print(f"{key}: {value}")