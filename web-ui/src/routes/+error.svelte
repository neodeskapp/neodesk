<!--
  Errors inside the app: an address no page has (404) or a page that
  failed to load. The look of the server's error pages (lib/public/ErrorPage).
  It is outside the groups whose layouts draw the "Powered by NeoDesk"
  badge, so it draws it itself.
-->
<script lang="ts">
	import { page } from '$app/state';
	import ErrorPage from '#lib/public/ErrorPage.svelte';
	import PoweredBy from '#lib/public/PoweredBy.svelte';
</script>

<ErrorPage
	status={page.status === 403 || page.status === 404 ? page.status : 500}
	details={import.meta.env.DEV ? (page.error?.message ?? '') : ''}
/>
<PoweredBy />
