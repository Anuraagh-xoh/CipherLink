
from app import create_app
import os

app = create_app()

if __name__ == '__main__':
    print("\n=== FINAL ROUTE CHECK ===")
    for rule in app.url_map.iter_rules():
        print(f"{rule.rule} -> {rule.endpoint}")

    app.run(
        host=os.environ.get('HOST', '127.0.0.1'),
        port=5000,
        debug=os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    )
