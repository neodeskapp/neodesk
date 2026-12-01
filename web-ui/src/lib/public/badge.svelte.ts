/**
 * Whether the page shows the console shell around an error (ErrorPage
 * for a signed-in person). The badge of the pages outside the console
 * stays away then: the console names NeoDesk in its own side bar, and an
 * error page inside the shell is no page a customer sees.
 */
export const badgeState = $state({ insideConsole: false });
