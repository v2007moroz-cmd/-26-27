import jakarta.servlet.*;
import jakarta.servlet.annotation.*;
import jakarta.servlet.http.*;

import java.io.IOException;
import java.io.PrintWriter;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;


public class SecureApp {}



class UserStore {

  static final Map<String, String> USERS = Map.of(
      "admin", "admin123",
      "user", "user123"
  );

  static boolean check(String login, String password) {
    return USERS.containsKey(login) && USERS.get(login).equals(password);
  }
}



@WebFilter("/*")
class SecurityFilter implements Filter {

  @Override
  public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
      throws IOException, ServletException {

    HttpServletRequest req = (HttpServletRequest) request;
    HttpServletResponse resp = (HttpServletResponse) response;

    req.setCharacterEncoding("UTF-8");
    resp.setCharacterEncoding("UTF-8");


    resp.setHeader("X-Content-Type-Options", "nosniff");
    resp.setHeader("X-Frame-Options", "DENY");
    resp.setHeader("X-XSS-Protection", "1; mode=block");
    resp.setHeader("Referrer-Policy", "no-referrer");
    resp.setHeader("Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'");

    String uri = req.getRequestURI();

    if (uri.endsWith("/secure")) {
      HttpSession session = req.getSession(false);
      if (session == null || session.getAttribute("user") == null) {
        resp.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        resp.getWriter().write("401 Unauthorized");
        return;
      }
    }

    chain.doFilter(request, response);
  }
}



@WebServlet("/login")
class LoginServlet extends HttpServlet {

  @Override
  protected void doGet(HttpServletRequest req, HttpServletResponse resp)
      throws IOException {

    resp.setContentType("text/html; charset=UTF-8");


    String csrf = Csrf.generate();
    req.getSession(true).setAttribute("csrf", csrf);

    String html = """
      <html><body>
      <h2>Login</h2>
      <form method="post">
        <input type="hidden" name="csrf" value="%s">
        Login: <input name="login"><br>
        Password: <input type="password" name="password"><br>
        <button>Login</button>
      </form>
      </body></html>
      """.formatted(csrf);

    resp.getWriter().write(html);
  }

  @Override
  protected void doPost(HttpServletRequest req, HttpServletResponse resp)
      throws IOException {

    String csrfSession = (String) req.getSession().getAttribute("csrf");
    String csrfForm = req.getParameter("csrf");

    if (!Csrf.valid(csrfSession, csrfForm)) {
      resp.setStatus(403);
      resp.getWriter().write("CSRF attack detected");
      return;
    }


    String login = Escaper.escape(req.getParameter("login"));
    String password = req.getParameter("password");

    if (UserStore.check(login, password)) {
      req.getSession().setAttribute("user", login);
      resp.sendRedirect("secure");
    } else {
      resp.getWriter().write("Invalid credentials");
    }
  }
}



@WebServlet("/secure")
class SecureServlet extends HttpServlet {

  @Override
  protected void doGet(HttpServletRequest req, HttpServletResponse resp)
      throws IOException {

    String user = (String) req.getSession().getAttribute("user");

    resp.setContentType("text/html; charset=UTF-8");
    resp.getWriter().write("""
      <html><body>
      <h2>Secure area</h2>
      User: <b>%s</b><br>
      <a href="logout">Logout</a>
      </body></html>
      """.formatted(Escaper.escape(user)));
  }
}



@WebServlet("/logout")
class LogoutServlet extends HttpServlet {
  @Override
  protected void doGet(HttpServletRequest req, HttpServletResponse resp)
      throws IOException {
    req.getSession().invalidate();
    resp.sendRedirect("login");
  }
}

 

class Csrf {
  private static final SecureRandom RND = new SecureRandom();

  static String generate() {
    byte[] b = new byte[32];
    RND.nextBytes(b);
    return Base64.getEncoder().encodeToString(b);
  }

  static boolean valid(String session, String form) {
    return session != null && session.equals(form);
  }
}


class Escaper {
  static String escape(String s) {
    if (s == null) return "";
    return s.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;");
  }
}
