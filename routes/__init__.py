from routes.api import api_bp
from routes.auth import auth_bp
from routes.customer import customer_bp
from routes.manufacturer import manufacturer_bp
from routes.public import public_bp


def register_blueprints(app):
    app.register_blueprint(public_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(manufacturer_bp)
    app.register_blueprint(customer_bp)
    app.register_blueprint(api_bp)
