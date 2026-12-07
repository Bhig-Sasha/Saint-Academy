import { defineConfig } from 'vite';
import { resolve } from 'path';

export default defineConfig({
  root: '.',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      input: {
        index:               resolve(__dirname, 'Index.html'),
        parentLogin:         resolve(__dirname, 'parent/login.html'),
        parentDashboard:     resolve(__dirname, 'parent/dashboard.html'),
        parentChildren:      resolve(__dirname, 'parent/children.html'),
        parentAcademics:     resolve(__dirname, 'parent/academics.html'),
        parentAttendance:    resolve(__dirname, 'parent/attendance.html'),
        parentFees:          resolve(__dirname, 'parent/fees.html'),
        parentAssignments:   resolve(__dirname, 'parent/assignments.html'),
        parentCalendar:      resolve(__dirname, 'parent/calendar.html'),
        parentAnnouncements: resolve(__dirname, 'parent/announcements.html'),
        parentProfile:       resolve(__dirname, 'parent/profile.html')
      }
    }
  }
});