import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { RequestLibrary, type ArchiveDay } from './request-library'

export const metadata = {
  title: 'Public request library',
  description: 'Sanitized public projections of retained AttackBox gateway requests.'
}

async function loadDays(): Promise<readonly ArchiveDay[]> {
  try {
    const index: unknown = JSON.parse(await readFile(join(process.cwd(), '..', 'findings', 'request-archive', 'index.json'), 'utf8'))
    if (!index || typeof index !== 'object' || !('days' in index) || !Array.isArray(index.days)) {
      throw new Error('The public request archive index is invalid.')
    }
    return index.days.map((entry: unknown) => {
      if (!entry || typeof entry !== 'object') throw new Error('Invalid public archive day.')
      const { date, count, outside, prompts, through } = entry as Partial<ArchiveDay>
      if (typeof date !== 'string' || !/^\d{4}-\d\d-\d\d$/.test(date) ||
        typeof count !== 'number' || !Number.isSafeInteger(count) || count < 0 ||
        typeof outside !== 'number' || !Number.isSafeInteger(outside) || outside < 0 || outside > count ||
        typeof prompts !== 'number' || !Number.isSafeInteger(prompts) || prompts < 0 || prompts > outside ||
        (through !== null && (typeof through !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(through)))) {
        throw new Error('Invalid public archive day.')
      }
      return { date, count, outside, prompts, through }
    })
  } catch (error) {
    if (error && typeof error === 'object' && 'code' in error && error.code === 'ENOENT') return []
    throw error
  }
}

export default async function PromptLibraryPage() {
  return <RequestLibrary days={await loadDays()} />
}
