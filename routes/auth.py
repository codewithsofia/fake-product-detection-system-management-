from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for

from models import Customer, Manufacturer, User, db

auth_bp = Blueprint("auth", __name__)


def _redirect_by_role(role: str):
    if role == "manufacturer":
        return redirect(url_for("manufacturer.dashboard"))
    return redirect(url_for("customer.dashboard"))


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return _redirect_by_role(g.user.role)

    selected_role = request.args.get("role", "customer")
    if selected_role not in ("manufacturer", "customer"):
        selected_role = "customer"

    if request.method == "POST":
        selected_role = request.form.get("role", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if selected_role not in ("manufacturer", "customer"):
            flash("Please select an account role (Manufacturer or Customer).", "danger")
            return render_template("auth/login.html", selected_role="customer")

        if not email or not password:
            flash("Email and password are required.", "danger")
            return render_template("auth/login.html", selected_role=selected_role, email=email)

        user = User.query.filter_by(email=email).first()
        if not user or not user.check_password(password):
            flash("Invalid email or password.", "danger")
            return render_template("auth/login.html", selected_role=selected_role, email=email)

        if not user.is_active:
            flash("This account has been deactivated. Contact support.", "danger")
            return render_template("auth/login.html", selected_role=selected_role, email=email)

        if user.role != selected_role:
            flash(
                f"This email is registered as a {user.role.title()} account. "
                "Please select the matching role to sign in.",
                "warning",
            )
            return render_template("auth/login.html", selected_role=user.role, email=email)

        session.clear()
        session.permanent = True
        session["user_id"] = user.id
        session["user_role"] = user.role

        flash(f"Signed in successfully as {user.full_name}.", "success")
        next_url = request.args.get("next") or request.form.get("next")
        if next_url and next_url.startswith("/") and not next_url.startswith("//"):
            return redirect(next_url)
        return _redirect_by_role(user.role)

    return render_template("auth/login.html", selected_role=selected_role)


@auth_bp.route("/register/manufacturer", methods=["GET", "POST"])
def register_manufacturer():
    if g.user is not None:
        return _redirect_by_role(g.user.role)

    form_data = {}
    if request.method == "POST":
        form_data = request.form.to_dict()
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        company_name = request.form.get("company_name", "").strip()
        registration_number = request.form.get("registration_number", "").strip()
        industry = request.form.get("industry", "").strip()
        website = request.form.get("website", "").strip()
        country = request.form.get("country", "").strip()
        address = request.form.get("address", "").strip()
        contact_email = request.form.get("contact_email", "").strip().lower() or email
        contact_phone = request.form.get("contact_phone", "").strip() or phone

        errors = []
        if not all([full_name, email, password, company_name, registration_number, industry, country, address]):
            errors.append("All required company and administrator fields must be filled.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters long.")
        if password != confirm_password:
            errors.append("Password and confirmation password do not match.")
        if User.query.filter_by(email=email).first():
            errors.append("An account with this email address already exists.")
        if Manufacturer.query.filter_by(registration_number=registration_number).first():
            errors.append("A manufacturer with this business registration number is already registered.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template("auth/register_manufacturer.html", form_data=form_data)

        user = User(
            email=email,
            role="manufacturer",
            full_name=full_name,
            phone=phone or contact_phone,
            is_active=True,
        )
        user.set_password(password)
        db.session.add(user)
        db.session.flush()

        manufacturer = Manufacturer(
            user_id=user.id,
            company_name=company_name,
            registration_number=registration_number,
            industry=industry,
            website=website or None,
            country=country,
            address=address,
            contact_email=contact_email,
            contact_phone=contact_phone or "N/A",
            verification_status="verified",
        )
        db.session.add(manufacturer)
        db.session.commit()

        session.clear()
        session.permanent = True
        session["user_id"] = user.id
        session["user_role"] = user.role
        flash("Manufacturer account created successfully.", "success")
        return redirect(url_for("manufacturer.dashboard"))

    return render_template("auth/register_manufacturer.html", form_data=form_data)


@auth_bp.route("/register/customer", methods=["GET", "POST"])
def register_customer():
    if g.user is not None:
        return _redirect_by_role(g.user.role)

    form_data = {}
    if request.method == "POST":
        form_data = request.form.to_dict()
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        city = request.form.get("city", "").strip()
        country = request.form.get("country", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        errors = []
        if not all([full_name, email, password]):
            errors.append("Full name, email, and password are required.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters long.")
        if password != confirm_password:
            errors.append("Password and confirmation password do not match.")
        if User.query.filter_by(email=email).first():
            errors.append("An account with this email address already exists.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template("auth/register_customer.html", form_data=form_data)

        user = User(
            email=email,
            role="customer",
            full_name=full_name,
            phone=phone or None,
            is_active=True,
        )
        user.set_password(password)
        db.session.add(user)
        db.session.flush()

        customer = Customer(
            user_id=user.id,
            city=city or None,
            country=country or None,
        )
        db.session.add(customer)
        db.session.commit()

        session.clear()
        session.permanent = True
        session["user_id"] = user.id
        session["user_role"] = user.role
        flash("Customer account registered successfully.", "success")
        return redirect(url_for("customer.dashboard"))

    return render_template("auth/register_customer.html", form_data=form_data)


@auth_bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("public.home"))
