(function () {
    'use strict';

    let csrfToken = '';

    class ApiError extends Error {
        constructor(status, code, message, payload) {
            super(message);
            this.name = 'ApiError';
            this.status = status;
            this.code = code;
            this.payload = payload || null;
        }
    }

    async function send(method, path, body) {
        const headers = { Accept: 'application/json' };
        const options = { method: method, headers: headers, credentials: 'same-origin', cache: 'no-store' };

        if (body !== undefined) {
            headers['Content-Type'] = 'application/json';
            options.body = JSON.stringify(body);
        }
        if (method !== 'GET' && method !== 'HEAD') {
            headers['X-CSRF-Token'] = csrfToken;
        }

        let response;
        try {
            response = await fetch(path, options);
        } catch (networkError) {
            throw new ApiError(0, 'network_error', 'Cannot reach the server. Check your connection and try again.', null);
        }

        let payload = null;
        const text = await response.text();
        if (text) {
            try {
                payload = JSON.parse(text);
            } catch (parseError) {
                payload = null;
            }
        }

        return { response: response, payload: payload };
    }

    async function request(method, path, body) {
        let result = await send(method, path, body);

        const csrfFailed = result.response.status === 403
            && result.payload
            && result.payload.error
            && result.payload.error.code === 'csrf_failed';

        if (csrfFailed) {
            const session = await send('GET', '/api/auth/session');
            if (session.response.ok && session.payload && typeof session.payload.csrfToken === 'string') {
                csrfToken = session.payload.csrfToken;
                result = await send(method, path, body);
            }
        }

        if (!result.response.ok) {
            const error = (result.payload && result.payload.error) || {};
            throw new ApiError(
                result.response.status,
                error.code || 'http_error',
                error.message || ('Request failed with status ' + result.response.status + '.'),
                result.payload
            );
        }

        return result.payload || {};
    }

    function applySession(data) {
        if (data && typeof data.csrfToken === 'string') {
            csrfToken = data.csrfToken;
        }
        return data;
    }

    window.TotpApi = {
        ApiError: ApiError,
        setCsrfToken: function (value) {
            csrfToken = typeof value === 'string' ? value : '';
        },
        getCsrfToken: function () {
            return csrfToken;
        },
        session: function () {
            return request('GET', '/api/auth/session').then(applySession);
        },
        login: function (email, password) {
            return request('POST', '/api/auth/login', { email: email, password: password }).then(applySession);
        },
        register: function (name, email, password) {
            return request('POST', '/api/auth/register', { name: name, email: email, password: password }).then(applySession);
        },
        logout: function () {
            return request('POST', '/api/auth/logout', {}).then(applySession);
        },
        listAccounts: function () {
            return request('GET', '/api/accounts');
        },
        addAccount: function (payload) {
            return request('POST', '/api/accounts', payload);
        },
        updateAccount: function (id, payload) {
            return request('PATCH', '/api/accounts/' + encodeURIComponent(id), payload);
        },
        deleteAccount: function (id) {
            return request('DELETE', '/api/accounts/' + encodeURIComponent(id));
        },
        getOtpauth: function (id) {
            return request('GET', '/api/accounts/' + encodeURIComponent(id) + '/otpauth');
        },
        verifyCode: function (id, code) {
            return request('POST', '/api/accounts/' + encodeURIComponent(id) + '/verify', { code: code });
        },
        exportAccounts: function () {
            return request('POST', '/api/accounts/export', {});
        }
    };
})();
