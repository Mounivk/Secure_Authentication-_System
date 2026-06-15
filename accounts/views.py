import jwt
import datetime
from django.conf import settings
from django.shortcuts import render, redirect
from django.contrib import messages
from .models import User


def register_view(request):
    if request.method == 'POST':
        username = request.POST.get('username')
        email = request.POST.get('email')
        password = request.POST.get('password')
        confirm_password = request.POST.get('confirm_password')

        # Validation
        if not username or not email or not password:
            messages.error(request, 'All fields are required.')
            return render(request, 'accounts/register.html')

        if len(password) < 8:
            messages.error(request, 'Password must be at least 8 characters.')
            return render(request, 'accounts/register.html')

        if password != confirm_password:
            messages.error(request, 'Passwords do not match.')
            return render(request, 'accounts/register.html')

        if User.objects.filter(username=username).exists():
            messages.error(request, 'Username already taken.')
            return render(request, 'accounts/register.html')

        if User.objects.filter(email=email).exists():
            messages.error(request, 'Email already registered.')
            return render(request, 'accounts/register.html')

        # Create user with bcrypt-hashed password
        user = User(username=username, email=email)
        user.set_password(password)
        user.save()

        messages.success(request, 'Registration successful! Please log in.')
        return redirect('login')

    return render(request, 'accounts/register.html')


def login_view(request):
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')

        try:
            user = User.objects.get(username=username)
        except User.DoesNotExist:
            messages.error(request, 'Invalid username or password.')
            return render(request, 'accounts/login.html')

        if not user.check_password(password):
            messages.error(request, 'Invalid username or password.')
            return render(request, 'accounts/login.html')

        # Generate JWT token
        payload = {
            'user_id': user.id,
            'username': user.username,
            'exp': datetime.datetime.utcnow() + datetime.timedelta(
                seconds=settings.JWT_EXP_DELTA_SECONDS
            ),
            'iat': datetime.datetime.utcnow()
        }
        token = jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)

        # Store JWT in session (cookie-based session storage)
        request.session['jwt_token'] = token
        request.session['user_id'] = user.id

        messages.success(request, f'Welcome back, {user.username}!')
        return redirect('dashboard')

    return render(request, 'accounts/login.html')


def dashboard_view(request):
    token = request.session.get('jwt_token')

    if not token:
        messages.error(request, 'Please log in to access the dashboard.')
        return redirect('login')

    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        messages.error(request, 'Session expired. Please log in again.')
        request.session.flush()
        return redirect('login')
    except jwt.InvalidTokenError:
        messages.error(request, 'Invalid session. Please log in again.')
        request.session.flush()
        return redirect('login')

    try:
        user = User.objects.get(id=payload['user_id'])
    except User.DoesNotExist:
        messages.error(request, 'User not found.')
        request.session.flush()
        return redirect('login')

    context = {
        'user': user,
        'token': token,
        'token_expiry': datetime.datetime.fromtimestamp(payload['exp']),
    }
    return render(request, 'accounts/dashboard.html', context)


def logout_view(request):
    request.session.flush()
    return render(request, 'accounts/logout.html')