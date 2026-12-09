import React, { useCallback, useEffect, useState } from 'react';
import { AuthProvider, useAuth } from './contexts/AuthContext.tsx';
import { ToastProvider } from './components/ToastContext.tsx';
import { ErrorBoundary } from './components/ErrorBoundary.tsx';
import { PublicNavbar } from './components/PublicNavbar.tsx';
import { PublicFooter } from './components/PublicFooter.tsx';
import { DashboardShell } from './components/DashboardShell.tsx';
import { HomePage } from './pages/HomePage.tsx';
import { AboutPage } from './pages/AboutPage.tsx';
import { HowItWorksPage } from './pages/HowItWorksPage.tsx';
import {
  AdminLoginPage,
  ForgotPasswordPage,
  LoginPage,
  RegisterPage,
  ResetPasswordPage,
} from './pages/AuthPages.tsx';
import { SecurityOverviewPage } from './pages/SecurityOverviewPage.tsx';
import { AdminBootstrapPage } from './pages/AdminBootstrapPage.tsx';
import {
  StudentAcademicsPage,
  StudentDashboardHome,
  StudentLabsPage,
  StudentLibraryPage,
  StudentLmsPage,
  StudentProfilePage,
  StudentWifiPage,
} from './pages/StudentPages.tsx';
import {
  FacultyAssignmentsPage,
  FacultyAttendanceAndMarksPage,
  FacultyDashboardHome,
  FacultyMaterialsPage,
  FacultyProfilePage,
  FacultyStudentsPage,
} from './pages/FacultyPages.tsx';
import {
  AdminAccountManagementPage,
  AdminDashboardHome,
  AdminProfilePage,
  AdminSecurityLogsPage,
  AdminSecuritySettingsPage,
  AdminUserManagementPage,
  UnauthorizedAccessScreen,
} from './pages/AdminPages.tsx';

function normalizePath(raw: string): string {
  const clean = raw.split('?')[0].replace(/\/+$/, '');
  return clean === '' ? '/' : clean;
}

function CampusRouter() {
  const { firebaseUser, profile, loading } = useAuth();
  const [currentPath, setCurrentPath] = useState<string>(() => normalizePath(window.location.pathname));
  const [currentSearch, setCurrentSearch] = useState<string>(() => window.location.search);

  const navigate = useCallback((target: string) => {
    const [rawPath, rawQuery] = target.split('?');
    const next = normalizePath(rawPath || '/');
    const nextSearch = rawQuery ? `?${rawQuery}` : '';
    if (next !== normalizePath(window.location.pathname) || nextSearch !== window.location.search) {
      window.history.pushState({}, '', `${next}${nextSearch}`);
    }
    setCurrentPath(next);
    setCurrentSearch(nextSearch);
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setCurrentPath(normalizePath(window.location.pathname));
      setCurrentSearch(window.location.search);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const isStudentRoute = currentPath === '/student' || currentPath.startsWith('/student/');
  const isFacultyRoute = currentPath === '/faculty' || currentPath.startsWith('/faculty/');
  const isAdminLoginRoute = currentPath === '/admin/login';
  const isBootstrapRoute = currentPath === '/admin-bootstrap' || currentPath === '/admin/bootstrap';
  const isAdminRoute =
    !isBootstrapRoute &&
    !isAdminLoginRoute &&
    (currentPath === '/admin' || currentPath.startsWith('/admin/'));
  const isProtectedRoute = isStudentRoute || isFacultyRoute || isAdminRoute;

  useEffect(() => {
    if (loading) return;
    if (isBootstrapRoute && !firebaseUser) {
      navigate('/login?redirect=/admin-bootstrap');
      return;
    }
    if (isProtectedRoute && !profile) {
      navigate(isAdminRoute ? '/admin/login' : '/login');
    }
  }, [loading, isBootstrapRoute, isProtectedRoute, isAdminRoute, firebaseUser, profile, navigate]);

  if (loading && (isProtectedRoute || isBootstrapRoute)) {
    return (
      <div className="min-h-screen bg-[#F4F7FB] flex items-center justify-center">
        <div className="text-center space-y-2.5">
          <div className="w-8 h-8 border-2 border-[#101B33] border-t-[#25C5D8] rounded-full animate-spin mx-auto" />
          <p className="text-sm font-medium text-slate-600">Verifying CampusPass session...</p>
        </div>
      </div>
    );
  }

  // Protected Role Guard
  if (isProtectedRoute) {
    if (!profile) return null;

    if (isAdminRoute && profile.role !== 'admin') {
      return <UnauthorizedAccessScreen requiredRole="admin" currentRole={profile.role} navigate={navigate} />;
    }
    if (isFacultyRoute && profile.role !== 'faculty') {
      return <UnauthorizedAccessScreen requiredRole="faculty" currentRole={profile.role} navigate={navigate} />;
    }
    if (isStudentRoute && profile.role !== 'student') {
      return <UnauthorizedAccessScreen requiredRole="student" currentRole={profile.role} navigate={navigate} />;
    }

    // Student Portal Routes
    if (isStudentRoute) {
      const studentMeta: Record<string, { title: string; subtitle?: string }> = {
        '/student': { title: 'Dashboard', subtitle: 'Overview of your academic standing, campus services, and active sessions.' },
        '/student/academics': { title: 'Academic Portal', subtitle: 'Attendance percentage, internal evaluation marks, semester grades, and weekly timetable.' },
        '/student/lms': { title: 'Learning Management System', subtitle: 'Faculty study materials, coursework submissions, and interactive quizzes.' },
        '/student/library': { title: 'Digital Library', subtitle: 'Search campus books, borrow copies, and review reading history.' },
        '/student/labs': { title: 'Computer Lab', subtitle: 'Inspect workstation availability and reserve timed lab slots.' },
        '/student/wifi': { title: 'College Wi-Fi', subtitle: 'Manage authenticated wireless sessions and test session expiry.' },
        '/student/profile': { title: 'Profile & Security', subtitle: 'Update personal details, change your password, and review account activity.' },
        '/student/security-overview': { title: 'Security Overview', subtitle: 'Beginner-friendly guide to how CampusPass protects your login and campus data.' },
      };
      const meta = studentMeta[currentPath] || studentMeta['/student'];

      return (
        <DashboardShell currentPath={currentPath} navigate={navigate} title={meta.title} subtitle={meta.subtitle}>
          {currentPath === '/student/academics' ? (
            <StudentAcademicsPage />
          ) : currentPath === '/student/lms' ? (
            <StudentLmsPage />
          ) : currentPath === '/student/library' ? (
            <StudentLibraryPage />
          ) : currentPath === '/student/labs' ? (
            <StudentLabsPage />
          ) : currentPath === '/student/wifi' ? (
            <StudentWifiPage />
          ) : currentPath === '/student/profile' ? (
            <StudentProfilePage />
          ) : currentPath === '/student/security-overview' ? (
            <SecurityOverviewPage navigate={navigate} />
          ) : (
            <StudentDashboardHome navigate={navigate} />
          )}
        </DashboardShell>
      );
    }

    // Faculty Portal Routes
    if (isFacultyRoute) {
      const facultyMeta: Record<string, { title: string; subtitle?: string }> = {
        '/faculty': { title: 'Dashboard', subtitle: 'Overview of enrolled students, published materials, and coursework.' },
        '/faculty/attendance': { title: 'Attendance Management', subtitle: 'Record and update student class attendance.' },
        '/faculty/marks': { title: 'Internal Marks & Grades', subtitle: 'Manage continuous evaluation marks and semester grades.' },
        '/faculty/assignments': { title: 'Assignments & Grading', subtitle: 'Publish coursework and evaluate student submissions.' },
        '/faculty/materials': { title: 'Study Materials', subtitle: 'Upload lecture notes, lab manuals, and reference guides.' },
        '/faculty/students': { title: 'Student Roster', subtitle: 'Inspect enrolled students and initialize subject records.' },
        '/faculty/profile': { title: 'Profile & Login Activity', subtitle: 'Manage your faculty profile, password, and authentication logs.' },
      };
      const meta = facultyMeta[currentPath] || facultyMeta['/faculty'];

      return (
        <DashboardShell currentPath={currentPath} navigate={navigate} title={meta.title} subtitle={meta.subtitle}>
          {currentPath === '/faculty/attendance' ? (
            <FacultyAttendanceAndMarksPage mode="attendance" />
          ) : currentPath === '/faculty/marks' ? (
            <FacultyAttendanceAndMarksPage mode="marks" />
          ) : currentPath === '/faculty/assignments' ? (
            <FacultyAssignmentsPage />
          ) : currentPath === '/faculty/materials' ? (
            <FacultyMaterialsPage />
          ) : currentPath === '/faculty/students' ? (
            <FacultyStudentsPage />
          ) : currentPath === '/faculty/profile' ? (
            <FacultyProfilePage />
          ) : (
            <FacultyDashboardHome navigate={navigate} />
          )}
        </DashboardShell>
      );
    }

    // Admin Portal Routes
    if (isAdminRoute) {
      const adminMeta: Record<string, { title: string; subtitle?: string }> = {
        '/admin': { title: 'Security Overview', subtitle: 'Campus-wide identity metrics, login statistics, and recent security events.' },
        '/admin/users': { title: 'User Management', subtitle: 'Search campus users and assign Student, Faculty, or Administrator roles.' },
        '/admin/accounts': { title: 'Account Management', subtitle: 'Activate, deactivate, lock accounts, and revoke active sessions.' },
        '/admin/logs': { title: 'Security Logs', subtitle: 'Inspect immutable Firestore audit logs and server-verified telemetry.' },
        '/admin/settings': { title: 'Security Settings', subtitle: 'Configure campus password policy and session timeouts.' },
        '/admin/profile': { title: 'Administrator Profile', subtitle: 'Manage administrator profile, password, and active session.' },
        '/admin/security-overview': { title: 'Security Overview', subtitle: 'Visual explanation of hashing, lockout, Firebase authentication, and role permissions.' },
      };
      const meta = adminMeta[currentPath] || adminMeta['/admin'];

      return (
        <DashboardShell currentPath={currentPath} navigate={navigate} title={meta.title} subtitle={meta.subtitle}>
          {currentPath === '/admin/users' ? (
            <AdminUserManagementPage />
          ) : currentPath === '/admin/accounts' ? (
            <AdminAccountManagementPage />
          ) : currentPath === '/admin/logs' ? (
            <AdminSecurityLogsPage />
          ) : currentPath === '/admin/settings' ? (
            <AdminSecuritySettingsPage />
          ) : currentPath === '/admin/profile' ? (
            <AdminProfilePage />
          ) : currentPath === '/admin/security-overview' ? (
            <SecurityOverviewPage navigate={navigate} />
          ) : (
            <AdminDashboardHome navigate={navigate} />
          )}
        </DashboardShell>
      );
    }
  }

  // Public Layout Routes (also handle Firebase action-code links)
  const searchParams = new URLSearchParams(currentSearch);
  const actionMode = searchParams.get('mode');
  const actionCode = searchParams.get('oobCode');
  const isResetActionRoute =
    currentPath === '/reset-password' ||
    currentPath === '/__/auth/action' ||
    ((currentPath === '/' || currentPath === '/forgot-password') &&
      actionMode === 'resetPassword' &&
      Boolean(actionCode));

  let publicContent: React.ReactNode;
  if (isResetActionRoute) {
    publicContent = <ResetPasswordPage navigate={navigate} />;
  } else if (currentPath === '/about') {
    publicContent = <AboutPage navigate={navigate} />;
  } else if (currentPath === '/how-it-works') {
    publicContent = <HowItWorksPage navigate={navigate} />;
  } else if (currentPath === '/login') {
    publicContent = <LoginPage navigate={navigate} />;
  } else if (isAdminLoginRoute) {
    publicContent = <AdminLoginPage navigate={navigate} />;
  } else if (currentPath === '/register') {
    publicContent = <RegisterPage navigate={navigate} />;
  } else if (currentPath === '/forgot-password') {
    publicContent = <ForgotPasswordPage navigate={navigate} />;
  } else if (currentPath === '/security-overview') {
    publicContent = <SecurityOverviewPage navigate={navigate} />;
  } else if (isBootstrapRoute) {
    if (!firebaseUser) return null;
    publicContent = <AdminBootstrapPage navigate={navigate} />;
  } else {
    publicContent = <HomePage navigate={navigate} />;
  }

  return (
    <div className="min-h-screen flex flex-col bg-[#F4F7FB] text-[#101B33]">
      <PublicNavbar currentPath={currentPath} navigate={navigate} />
      <main className="flex-1">{publicContent}</main>
      <PublicFooter navigate={navigate} />
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <ToastProvider>
        <AuthProvider>
          <CampusRouter />
        </AuthProvider>
      </ToastProvider>
    </ErrorBoundary>
  );
}
