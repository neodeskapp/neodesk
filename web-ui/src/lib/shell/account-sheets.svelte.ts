/**
 * The sheets the account menu opens (setupKit's accountItems): the console
 * layout draws them while they are open.
 */
class AccountSheets {
	/** Signed-in devices: the account's sessions on other browsers */
	sessions = $state(false);
}

export const accountSheets = new AccountSheets();
