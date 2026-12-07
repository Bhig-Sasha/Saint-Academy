import { defineConfig } from 'vite';
import { resolve } from 'path';

export default defineConfig({
  root: 'public',
  publicDir: false,
  base: '/',
  build: {
    outDir: '../dist',
    emptyOutDir: true,
    rollupOptions: {
      input: {
        index:               resolve(__dirname, 'public/index.html'),
        parentLogin:         resolve(__dirname, 'public/parent/login.html'),
        parentDashboard:     resolve(__dirname, 'public/parent/home.html'),
        parentChildren:      resolve(__dirname, 'public/parent/student.html'),
        parentAcademics:     resolve(__dirname, 'public/parent/records.html'),
        parentAttendance:    resolve(__dirname, 'public/parent/attendance.html'),
        parentFees:          resolve(__dirname, 'public/parent/fees.html'),
        parentAssignments:   resolve(__dirname, 'public/parent/assignment.html'),
        parentCalendar:      resolve(__dirname, 'public/parent/calendar.html'),
        parentAnnouncements: resolve(__dirname, 'public/parent/inform.html'),
        parentProfile:       resolve(__dirname, 'public/parent/profile.html')
      }
    }
  }
});