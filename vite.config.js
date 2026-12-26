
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
        // Main
        index: resolve(__dirname, 'public/index.html'),
        ManagementLogin: resolve(__dirname, 'public/Ad-login.html'),

        // Parent Portal
        parentLogin:         resolve(__dirname, 'public/parent/login.html'),
        parentDashboard:     resolve(__dirname, 'public/parent/home.html'),
        parentChildren:      resolve(__dirname, 'public/parent/student.html'),
        parentAcademics:     resolve(__dirname, 'public/parent/records.html'),
        parentAttendance:    resolve(__dirname, 'public/parent/attendance.html'),
        parentFees:          resolve(__dirname, 'public/parent/fees.html'),
        parentAssignments:   resolve(__dirname, 'public/parent/assignment.html'),
        parentCalendar:      resolve(__dirname, 'public/parent/calendar.html'),
        parentAnnouncements: resolve(__dirname, 'public/parent/inform.html'),
        parentProfile:       resolve(__dirname, 'public/parent/profile.html'),

        // Staff Portal
        staffLogin:          resolve(__dirname, 'public/staff/st-login.html'),
        staffDashboard:      resolve(__dirname, 'public/staff/st-home.html'),
        staffClasses:        resolve(__dirname, 'public/staff/st-classes.html'),
        staffSubjects:       resolve(__dirname, 'public/staff/st-subjects.html'),
        staffStudents:       resolve(__dirname, 'public/staff/st-student.html'),
        staffAttendance:     resolve(__dirname, 'public/staff/st-attendance.html'),
        staffAssignments:    resolve(__dirname, 'public/staff/st-assignment.html'),
        staffAssessment:     resolve(__dirname, 'public/staff/st-assessment.html'),
        staffTimetable:      resolve(__dirname, 'public/staff/st-timetable.html'),
        staffAnnouncements:  resolve(__dirname, 'public/staff/st-announcements.html'),
        staffProfile:        resolve(__dirname, 'public/staff/st-profile.html'),

        // Admin Portal
        adminDashboard:      resolve(__dirname, 'public/admin/ad-dashboard.html'),
        adminStudents:       resolve(__dirname, 'public/admin/ad-students.html'),
        adminClasses:        resolve(__dirname, 'public/admin/ad-classes.html'),
        adminStaff:          resolve(__dirname, 'public/admin/ad-staff.html'),
        adminSubjects:       resolve(__dirname, 'public/admin/ad-subjects.html'),
        adminAttendance:     resolve(__dirname, 'public/admin/ad-attendance.html'),
        adminResults:        resolve(__dirname, 'public/admin/ad-results.html'),
        adminTimetable:      resolve(__dirname, 'public/admin/ad-timetable.html'),
        adminAnnouncements:  resolve(__dirname, 'public/admin/ad-announcements.html'),
        adminCalendar:       resolve(__dirname, 'public/admin/ad-calendar.html'),
        adminReports:        resolve(__dirname, 'public/admin/ad-reports.html'),
        adminUsers:          resolve(__dirname, 'public/admin/ad-users.html'),
        adminProfile:        resolve(__dirname, 'public/admin/ad-profile.html'),

        // Bursary Portal
        bursaryDashboard:    resolve(__dirname, 'public/auth/au-home.html'),
        bursaryPayments:     resolve(__dirname, 'public/auth/au-payment.html'),
        bursaryProfile:      resolve(__dirname, 'public/auth/au-profile.html'),
        bursaryRecords:      resolve(__dirname, 'public/auth/au-record.html'),
        bursaryStudents:     resolve(__dirname, 'public/auth/au-student.html')
      }
    }
  }
});
