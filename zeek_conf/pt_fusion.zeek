@load base/frameworks/intel
@load policy/frameworks/intel/seen

module PTFusion;

export {
    const feeds: set[string] = {} &redef;
}

global pending: set[string];

# Wait for all initial imports before reading packets from a short capture.
event zeek_init() &priority=6
    {
    for ( feed in feeds )
        add pending[feed];
    if ( |pending| > 0 )
        suspend_processing();
    }

function finish_import(source: string)
    {
    if ( source !in pending )
        return;
    delete pending[source];
    if ( |pending| == 0 )
        continue_processing();
    }

event Input::end_of_data(name: string, source: string)
    {
    finish_import(source);
    }

event Intel::read_error(desc: Input::EventDescription, message: string, level: Reporter::Level)
    {
    finish_import(desc$source);
    }
