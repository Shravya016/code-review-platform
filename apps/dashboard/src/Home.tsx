type HomeProps = {
  theme: "dark" | "light";
  onToggleTheme: () => void;
  onOpenWorkspace: () => void;
};

const FEATURES = [
  {
    title: "Paste any file",
    body: "Drop in a snippet or a full module. The reviewer reads the code currently in the editor.",
  },
  {
    title: "Line-level findings",
    body: "Bugs, security issues, and quality problems come back with the line, the reason, and a fix.",
  },
  {
    title: "Fix without losing context",
    body: "Apply one fix or the remaining ones. Other comments stay on screen until you are done.",
  },
];

export function Home({ theme, onToggleTheme, onOpenWorkspace }: HomeProps) {
  return (
    <div className="home">
      <header className="home-nav">
        <div className="home-brand">
          <div className="logo">CR</div>
          <strong>CodeReview</strong>
        </div>
        <div className="home-nav-actions">
          <button type="button" className="theme-toggle" onClick={onToggleTheme}>
            {theme === "dark" ? "Light" : "Dark"}
          </button>
          <button type="button" className="primary" onClick={onOpenWorkspace}>
            Open workspace
          </button>
        </div>
      </header>

      <main className="home-main">
        <section className="home-hero">
          <p className="home-kicker">Local code review</p>
          <h1>Review the file. Fix the line. Keep shipping.</h1>
          <p className="home-lead">
            A small workspace for checking bugs, security issues, and code quality before a change
            goes out. Paste code, run a review, and apply the fix on the reported line.
          </p>
          <div className="home-cta">
            <button type="button" className="primary home-primary" onClick={onOpenWorkspace}>
              Start reviewing
            </button>
            <a className="ghost home-secondary" href="#features">
              See how it works
            </a>
          </div>
        </section>

        <section className="home-preview" aria-hidden="true">
          <div className="home-preview-bar">
            <span>users.py</span>
            <span>Saved</span>
          </div>
          <div className="home-preview-grid">
            <pre>{`1  def get_user(conn, user_id):
2      query = "SELECT * FROM users WHERE id = " + user_id
3      return conn.execute(query).fetchone()`}</pre>
            <div className="home-preview-finding">
              <span>security · line 2</span>
              <strong>SQL injection</strong>
              <p>The query is built with string concatenation. Use a bound parameter.</p>
            </div>
          </div>
        </section>

        <section className="home-features" id="features">
          {FEATURES.map((feature) => (
            <article key={feature.title}>
              <h2>{feature.title}</h2>
              <p>{feature.body}</p>
            </article>
          ))}
        </section>
      </main>

      <footer className="home-foot">
        <span>CodeReview</span>
        <span>Built for a local review loop</span>
      </footer>
    </div>
  );
}
