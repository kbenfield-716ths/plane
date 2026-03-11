# RBAC Middleware for Plane Features
# Checks user permissions and restricts access based on role
# Shares authentication with JamboHub

from django.http import JsonResponse, HttpResponseForbidden
from django.utils.deprecation import MiddlewareMixin
from django.contrib.auth.models import AnonymousUser
import json
import logging

logger = logging.getLogger(__name__)

class PlaneRBACMiddleware(MiddlewareMixin):
    """
    Middleware to enforce role-based access control for Plane features.

    Permissions:
    - Everyone: Read wiki, read-only access to projects
    - Admins: Create/edit tasks, manage projects, manage budgets

    Roles are inherited from JamboHub authentication system.
    """

    # Routes that require admin role
    ADMIN_ONLY_ROUTES = [
        '/admin/plane/api/workspaces/',       # Create workspace
        '/admin/plane/api/projects/',          # Create project
        '/admin/plane/api/issues/',            # Create/edit issues (tasks)
        '/admin/plane/api/cycles/',            # Create cycles
        '/admin/plane/api/estimates/',         # Edit estimates
        '/admin/plane/api/members/',           # Manage members
        '/admin/plane/api/settings/',          # Settings
    ]

    # Routes accessible to everyone
    PUBLIC_ROUTES = [
        '/admin/plane/api/pages/',             # Wiki (read)
        '/admin/plane/api/page-blocks/',       # Wiki blocks (read)
        '/health',                             # Health check
        '/api/health/',                        # API health check
    ]

    # Wiki/documentation read routes
    READ_ONLY_ROUTES = [
        '/admin/plane/',                       # Dashboard (read-only)
        '/admin/plane/api/issues/',            # GET only
        '/admin/plane/api/projects/',          # GET only
        '/admin/plane/api/workspaces/',        # GET only
    ]

    def process_request(self, request):
        """
        Check permissions before processing request.
        """
        path = request.path
        method = request.method

        # Allow health checks
        if path in ['/health', '/api/health/']:
            return None

        # Allow static files
        if path.startswith('/static/') or path.startswith('/media/'):
            return None

        # Allow public routes
        if path in self.PUBLIC_ROUTES:
            return None

        # Get user from request (set by JamboHub auth)
        user = self._get_user(request)

        # Unauthenticated users
        if not user or not user.is_authenticated:
            return self._forbidden_response(request, "User not authenticated")

        # Check if user is admin (from JamboHub)
        is_admin = self._is_admin(user)

        # ADMIN-ONLY routes
        if any(path.startswith(route) for route in self.ADMIN_ONLY_ROUTES):
            if not is_admin:
                return self._forbidden_response(
                    request,
                    "Admin access required for this operation"
                )

        # READ-ONLY routes (allow GET for everyone, PUT/POST/DELETE for admins)
        if method in ['POST', 'PUT', 'PATCH', 'DELETE']:
            if any(path.startswith(route) for route in self.READ_ONLY_ROUTES):
                if not is_admin:
                    return self._forbidden_response(
                        request,
                        f"{method} access requires admin role"
                    )

        # Wiki editing requires admin
        if '/pages/' in path and method in ['POST', 'PUT', 'PATCH', 'DELETE']:
            if not is_admin:
                return self._forbidden_response(
                    request,
                    "Wiki editing requires admin role"
                )

        return None

    def _get_user(self, request):
        """
        Get user from request.
        User is set by JamboHub authentication middleware.
        """
        if hasattr(request, 'user'):
            return request.user

        # Try to get from session
        if 'user_id' in request.session:
            try:
                from django.contrib.auth.models import User
                return User.objects.get(id=request.session['user_id'])
            except User.DoesNotExist:
                return None

        # Try to get from JWT token
        auth_header = request.META.get('HTTP_AUTHORIZATION', '')
        if auth_header.startswith('Bearer '):
            token = auth_header[7:]
            user = self._verify_jwt(token)
            if user:
                request.user = user
                return user

        return None

    def _is_admin(self, user):
        """
        Check if user is admin.
        Admin status comes from JamboHub user record.
        """
        if not user:
            return False

        # Check various admin indicators
        return (
            user.is_superuser or
            user.is_staff or
            getattr(user, 'is_admin', False) or
            getattr(user, 'role', None) == 'admin'
        )

    def _verify_jwt(self, token):
        """
        Verify JWT token from JamboHub.
        """
        try:
            import jwt
            from django.conf import settings

            # Decode token using JamboHub's secret key
            payload = jwt.decode(
                token,
                settings.SECRET_KEY,
                algorithms=['HS256']
            )

            # Extract user info
            user_id = payload.get('user_id')
            if user_id:
                from django.contrib.auth.models import User
                return User.objects.get(id=user_id)

        except Exception as e:
            logger.warning(f"JWT verification failed: {e}")

        return None

    def _forbidden_response(self, request, message):
        """
        Return appropriate forbidden response based on content type.
        """
        if self._is_json_request(request):
            return JsonResponse({
                'error': message,
                'status': 'forbidden',
                'code': 403
            }, status=403)
        else:
            return HttpResponseForbidden(f"<h1>403 Forbidden</h1><p>{message}</p>")

    def _is_json_request(self, request):
        """
        Check if request expects JSON response.
        """
        return (
            request.path.startswith('/api/') or
            'application/json' in request.META.get('HTTP_ACCEPT', '')
        )


class JamboHubAuthMiddleware(MiddlewareMixin):
    """
    Middleware to handle JamboHub authentication for Plane.

    Validates JamboHub sessions and adds user to request.
    """

    def process_request(self, request):
        """
        Attach authenticated user from JamboHub to request.
        """
        # Get auth token from cookie or header
        token = (
            request.COOKIES.get('auth_token') or
            request.META.get('HTTP_AUTHORIZATION', '').replace('Bearer ', '')
        )

        if not token:
            request.user = AnonymousUser()
            return None

        # Verify token with JamboHub
        user = self._verify_jambohub_token(token)
        if user:
            request.user = user
        else:
            request.user = AnonymousUser()

        return None

    def _verify_jambohub_token(self, token):
        """
        Verify token with JamboHub authentication system.
        """
        try:
            import jwt
            from django.conf import settings

            # Decode JWT token
            payload = jwt.decode(
                token,
                settings.SECRET_KEY,
                algorithms=['HS256']
            )

            # Get or create user
            from django.contrib.auth.models import User

            user_data = payload.get('user', {})
            email = user_data.get('email') or payload.get('email')
            user_id = payload.get('user_id')

            if user_id:
                user, created = User.objects.get_or_create(
                    id=user_id,
                    defaults={
                        'email': email,
                        'username': email.split('@')[0] if email else f'user_{user_id}',
                        'is_staff': payload.get('is_admin', False),
                        'is_superuser': payload.get('is_admin', False),
                    }
                )

                # Update user info if changed
                if created or user.email != email:
                    user.email = email
                    user.is_staff = payload.get('is_admin', False)
                    user.is_superuser = payload.get('is_admin', False)
                    user.save()

                return user

        except Exception as e:
            logger.warning(f"JamboHub token verification failed: {e}")

        return None


# Permission Decorators for Views

from functools import wraps
from django.core.exceptions import PermissionDenied

def admin_required(view_func):
    """
    Decorator to require admin role for a view.
    """
    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        user = request.user
        if not user or not user.is_authenticated:
            return JsonResponse({
                'error': 'Authentication required',
                'status': 'unauthorized'
            }, status=401)

        if not (user.is_superuser or user.is_staff):
            return JsonResponse({
                'error': 'Admin access required',
                'status': 'forbidden'
            }, status=403)

        return view_func(request, *args, **kwargs)

    return wrapper


def authenticated_required(view_func):
    """
    Decorator to require authentication for a view.
    """
    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        user = request.user
        if not user or not user.is_authenticated:
            return JsonResponse({
                'error': 'Authentication required',
                'status': 'unauthorized'
            }, status=401)

        return view_func(request, *args, **kwargs)

    return wrapper


def admin_or_readonly(view_func):
    """
    Decorator to allow authenticated users to read, but require admin to write.
    """
    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        user = request.user
        if not user or not user.is_authenticated:
            return JsonResponse({
                'error': 'Authentication required',
                'status': 'unauthorized'
            }, status=401)

        # Allow admins to do anything
        if user.is_superuser or user.is_staff:
            return view_func(request, *args, **kwargs)

        # Allow non-admins to read only (GET)
        if request.method == 'GET':
            return view_func(request, *args, **kwargs)

        # Deny write operations for non-admins
        return JsonResponse({
            'error': 'Admin access required to modify data',
            'status': 'forbidden'
        }, status=403)

    return wrapper
