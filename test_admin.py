import unittest
import sqlite3
from app import app, get_db_connection

class TrekAppAdminTestCase(unittest.TestCase):
    def setUp(self):
        # Configure app for testing
        app.config['TESTING'] = True
        app.config['WTF_CSRF_ENABLED'] = False
        self.client = app.test_client()
        
        # Clear out tables to have a clean slate for test run
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM treks")
        cursor.execute("DELETE FROM bookings")
        cursor.execute("DELETE FROM staff")
        cursor.execute("DELETE FROM users")
        conn.commit()
        conn.close()

    def tearDown(self):
        pass

    def test_admin_protection(self):
        """
        Verify that admin routes redirect to /login when not logged in as admin.
        """
        # Test dashboard protection
        response = self.client.get('/admin/dashboard', follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login', response.headers['Location'])

        # Test treks list protection
        response = self.client.get('/admin/treks', follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login', response.headers['Location'])

        # Test add trek protection
        response = self.client.get('/admin/treks/add', follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login', response.headers['Location'])

    def test_admin_flow(self):
        """
        Complete flow: login, dashboard counts, add trek, edit trek, delete trek, and direct deletion check.
        """
        # 1. Login as admin
        # Default seeded admin credentials: username='admin', password='admin123'
        response = self.client.post('/login', data={
            'role': 'admin',
            'email_username': 'admin',
            'password': 'admin123'
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Logged in successfully", response.data)

        # 2. Check dashboard metrics are initially 0
        response = self.client.get('/admin/dashboard')
        self.assertEqual(response.status_code, 200)
        # Check for initial counts inside html
        self.assertIn(b"Total Treks", response.data)
        self.assertIn(b"Total Bookings", response.data)
        self.assertIn(b"Total Users & Staff", response.data)

        # 3. Add a new trek
        response = self.client.post('/admin/treks/add', data={
            'name': 'Himalayan Ridge',
            'location': 'Uttarakhand',
            'difficulty': 'Moderate',
            'duration': '5',
            'available_slots': '15',
            'start_date': '2026-08-10',
            'end_date': '2026-08-15'
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Trek added successfully", response.data)

        # 4. Check trek list shows the new trek with 'pending' status
        response = self.client.get('/admin/treks')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Himalayan Ridge', response.data)
        self.assertIn(b'Uttarakhand', response.data)
        self.assertIn(b'Moderate', response.data)
        self.assertIn(b'Pending', response.data)
        self.assertIn(b'5 days', response.data)

        # Fetch trek ID from database
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM treks WHERE name = 'Himalayan Ridge'")
        trek_row = cursor.fetchone()
        self.assertIsNotNone(trek_row)
        trek_id = trek_row['id']
        conn.close()

        # 5. Edit Trek - GET method should pre-populate difficulty and duration
        response = self.client.get(f'/admin/treks/edit/{trek_id}')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Himalayan Ridge', response.data)
        self.assertIn(b'value="5"', response.data)  # check duration input value
        self.assertIn(b'<option value="Moderate" selected>', response.data)

        # 6. Edit Trek - POST method to update fields
        response = self.client.post(f'/admin/treks/edit/{trek_id}', data={
            'name': 'Himalayan Ridge Peak',
            'location': 'Himachal',
            'difficulty': 'Hard',
            'duration': '6',
            'available_slots': '20',
            'start_date': '2026-08-11',
            'end_date': '2026-08-17'
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Trek updated successfully", response.data)

        # Verify updated info in the list
        response = self.client.get('/admin/treks')
        self.assertIn(b'Himalayan Ridge Peak', response.data)
        self.assertIn(b'Himachal', response.data)
        self.assertIn(b'Hard', response.data)
        self.assertIn(b'6 days', response.data)

        # 7. Check updated dashboard counts
        response = self.client.get('/admin/dashboard')
        # Total treks count is inside the template
        self.assertIn(b'<h3 class="card-title fw-bold">1</h3>', response.data)

        # 8. Delete Trek
        response = self.client.post(f'/admin/treks/delete/{trek_id}', follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Trek deleted successfully", response.data)

        # Verify it's no longer in the list
        response = self.client.get('/admin/treks')
        self.assertNotIn(b'Himalayan Ridge Peak', response.data)
        self.assertIn(b'No treks found in the database', response.data)

if __name__ == '__main__':
    unittest.main()
