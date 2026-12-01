import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import Link from 'next/link'
import { notFound } from 'next/navigation'
import { compileMdx } from 'nextra/compile'
import { MDXRemote } from 'nextra/mdx-remote'
import { Mermaid } from '../../../diagram'
import { actorDossiers } from '../actors'

export const dynamicParams = false
export const generateStaticParams = () => actorDossiers.map(({ slug }) => ({ actor: slug }))
type Props = { params: Promise<{ actor: string }> }

export async function generateMetadata({ params }: Props) {
  const { actor } = await params
  const meta = actorDossiers.find(a => a.slug === actor)
  return {
    title: meta ? `${meta.nickname} · Threat Actor Dossier` : 'Threat Actor Dossier',
    description: meta?.summary,
  }
}

export default async function ActorDossierPage({ params }: Props) {
  const { actor } = await params
  const meta = actorDossiers.find(a => a.slug === actor) ?? notFound()
  const mdPath = join(process.cwd(), '..', 'findings', 'actors', `${meta.slug}.md`)
  const markdown = await readFile(mdPath, 'utf8')
  const compiledSource = await compileMdx(markdown, { mdxOptions: { format: 'md' } })

  return (
    <main style={{ maxWidth: '76rem', margin: '2rem auto', padding: '0 1.25rem 3.5rem', minWidth: 0 }}>
      <nav
        aria-label="Actor dossier navigation"
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          justifyContent: 'space-between',
          gap: '8px 16px',
          paddingBottom: '0.85rem',
          marginBottom: '1.25rem',
          borderBottom: '1px solid currentColor',
          fontFamily: 'ui-monospace, Menlo, Consolas, monospace',
          fontSize: '12px',
          textTransform: 'uppercase',
          letterSpacing: '0.1em',
        }}
      >
        <Link href="/findings/#attack-dossiers">← Back to Actor Dossiers</Link>
        <span>
          {meta.nickname} · {meta.actorId} · {meta.threatClass}
        </span>
      </nav>

      <article data-pagefind-body>
        <MDXRemote compiledSource={compiledSource} components={{ Mermaid }} scope={{ Mermaid }} />
      </article>

      <nav
        aria-label="Other threat actor dossiers"
        style={{
          marginTop: '2.5rem',
          paddingTop: '1.25rem',
          borderTop: '1px dashed currentColor',
        }}
      >
        <h2 style={{ fontSize: '14px', textTransform: 'uppercase', letterSpacing: '0.14em', fontFamily: 'ui-monospace, Menlo, Consolas, monospace' }}>
          Explore Other Threat Actor Dossiers
        </h2>
        <ul style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))', gap: '8px', listStyle: 'none', padding: 0, marginTop: '0.75rem' }}>
          {actorDossiers
            .filter(a => a.slug !== meta.slug)
            .map(a => (
              <li key={a.slug} style={{ fontSize: '13px' }}>
                <Link href={`/findings/actors/${a.slug}/`} style={{ fontFamily: 'ui-monospace, Menlo, Consolas, monospace', fontWeight: 700 }}>
                  {a.nickname}
                </Link>{' '}
                — {a.archetype}
              </li>
            ))}
        </ul>
      </nav>
    </main>
  )
}
