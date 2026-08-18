# Hammad Zahoor — Complete Real Dashboard

This is a real full-stack starter, not a static demo.

Included:
- Server-side signup/login
- SQLite database
- Secure password hashing with bcrypt
- Server-side sessions stored in SQLite
- User profile editing
- Password change
- Projects CRUD
- Tasks CRUD
- Messages + unread/read state
- Dashboard statistics
- Logout
- Security headers with Helmet
- Login/signup rate limiting
- Responsive mobile UI

## Run on a computer/server
1. Install Node.js 18+.
2. Open this folder in a terminal.
3. Run: npm install
4. Set a strong SESSION_SECRET environment variable.
5. Run: npm start
6. Open: http://localhost:3000

For public production deployment, use HTTPS, a strong secret, a proper production database/session-store strategy, backups, monitoring and email infrastructure for password recovery. Do not publish the default SESSION_SECRET.
