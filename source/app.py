"""Start Krav-Bondanh or expose app:app to a WSGI server."""

if __package__:
    from .krav import create_app
    from .krav.cli import main
else:
    from krav import create_app
    from krav.cli import main

app = create_app()

if __name__ == "__main__":
    main(app)
