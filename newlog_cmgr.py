import pymssql
import pandas as pd
import xml.etree.ElementTree as ET
import os
import json
from datetime import datetime
import logging
from logging.handlers import RotatingFileHandler
from datetime import timedelta
import shutil

STATE_FILE = "processing_state.json"

class ConfigFile(Exception):
    pass
class ShapeError(Exception):
    pass
class DBError(Exception):
    pass
class NoChanges(Exception):
    pass

def connect_to_ctrlmgr(s_server,s_user,s_pwd,s_db,slogger):
    try:
        conn = pymssql.connect(server=s_server,user=s_user,password=s_pwd,database=s_db,timeout=15,autocommit=True  )
        slogger.info (f"Connected to Database with {s_server}")
        return conn
    except pymssql.Error as e:
        slogger.error(f"Error connecting to database when using {s_server} {s_user} {s_db}: {e}")
        return None

def execute_query(conn, query):
    try:
       cursor = conn.cursor()
       cursor.execute(query)
       data = cursor.fetchall()
       column_names = [column[0] for column in cursor.description]
       cursor.close()

       df_table = pd.DataFrame(data, columns=column_names)

       return df_table
    except:
        return pd.DataFrame()

def setup_logger(log_file):
    """Sets up a logger with a file handler and a rotating file handler.

    Args:
        log_file: The path to the log file.
    """
    logger = logging.getLogger(__name__)
    logger.setLevel(logging.INFO)

    # Create a formatter
    formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')

    # Create a file handler
    file_handler = logging.FileHandler(log_file, mode='a')
    file_handler.setFormatter(formatter)

    # Create a rotating file handler
    rotating_file_handler = RotatingFileHandler(log_file, maxBytes=3 * 1024 * 1024, backupCount=5,mode='a')
    rotating_file_handler.setFormatter(formatter)

    # Add handlers to the logger
    #logger.addHandler(file_handler)  We prefer rotating format
    logger.addHandler(rotating_file_handler)

    return logger

def read_xml_values(element, row_data, is_role, count_permissions):
    counter = count_permissions

    for child in element:
        if child.text:
            tag_child = child.tag
            if element.tag == 'app':
                if tag_child == 'appId':
                    val_app = child.text
                if tag_child == 'appName':
                    tag_child = "appName_" + val_app
            if element.tag == 'Permission' and is_role:
                if tag_child == 'ID':
                    val_perm = child.text
                if tag_child == 'Selected':
                    tag_child = "Permission_" + val_perm                 
            row_data['XMLr_' + tag_child] = child.text 

        read_xml_values(child, row_data, is_role, counter)

def load_processing_state():
    """Load the processing state including last processed ID and user states"""
    if not os.path.exists(STATE_FILE):
        return {
            'last_processed_id': 0,
            'user_states': {}
        }
    
    with open(STATE_FILE, 'r') as f:
        return json.load(f)  # JSON loads numbers as int/float automatically

def save_processing_state(state):
    """Save the processing state including last processed ID and user states"""
    # Convert all values to JSON-serializable types
    serializable_state = {
        'last_processed_id': int(state['last_processed_id']),  # Force conversion to native Python int
        'user_states': {
            userid: {
                'exists': bool(user_state['exists']),
                'attributes': {
                    attr: str(val) for attr, val in user_state['attributes'].items()  # Ensure string values
                },
                'last_action': int(user_state['last_action']),
                'last_command': str(user_state['last_command']),
                'object_type': str(user_state['object_type'])
            }
            for userid, user_state in state['user_states'].items()
        }
    }
    
    with open(STATE_FILE, 'w') as f:
        json.dump(serializable_state, f, indent=2)

def accum_apps(user_apps,userid,permission,action):
    if userid not in user_apps:
        user_apps[userid] = set()

    role_minus = '(-)' + permission  #try looking for a negative role which means I have a pending role to be created.
    if action == 'Create':  # Add role
        if role_minus in user_apps[userid]:
            user_apps[userid].discard(role_minus)  #Delete negative and 
            user_apps[userid].add(permission)   # Create positive
        else:
            user_apps[userid].add(permission)
    elif action == 'Delete':  # Remove role
        user_apps[userid].discard(permission)
    return user_apps

def process_csv(input_df, last_processed_id, previous_user_states,vals_to_show,labels_to_show,logger):
    # Read CSV file
    #df = pd.read_csv(input_csv)
    
    logger.info(f"Analyzing process")

    df = input_df.copy()
    logger.info(f"Initial data {df.shape}")

    # Filter only new rows (ID > last_processed_id)
    df = df[df['ID'] > last_processed_id]
    
    if df.empty:
        return pd.DataFrame(), last_processed_id, previous_user_states
    
    # Rename ID to ID_Main
    df = df.rename(columns={'ID': 'ID_Main'})
    
    # Convert dates to datetime objects for proper sorting
    df['Insert_Date'] = pd.to_datetime(df['Insert_Date'])    
    
    # Filtering logic
    word_for_audit = 'NAV360'
    discard_groups = 'ACMGroup'
    role_extended_rows = df[(df['Object_Name'] == 'RoleExtended') & 
                          (df['Insert_Source'] != word_for_audit)]
    other_rows = df[(df['Object_Name'] != 'RoleExtended') & 
                   ((df['Insert_Source'] == word_for_audit) & (df['Object_Name'] != discard_groups)) ]
    df = pd.concat([role_extended_rows, other_rows])

    if df.empty: #let's validate again since we could have no NAV360 to process
        return pd.DataFrame(), last_processed_id, previous_user_states
    
    df['Command'] = df['Command'].replace({'del': 'DELETE'})
    
    df['Userid'] = (
        df['AgentIdXml']
        .fillna(df['UserNameXml'])
        .fillna(df['RoleNameXml'])
        .fillna(df['User_Name'])
    )
    
    df['ObjectType'] = 'Unknown'
    df.loc[df['AgentIdXml'].notna(), 'ObjectType'] = 'Agent'
    df.loc[df['UserNameXml'].notna() & df['ObjectType'].eq('Unknown'), 'ObjectType'] = 'User'
    df.loc[df['RoleNameXml'].notna() & df['ObjectType'].eq('Unknown'), 'ObjectType'] = 'Role'
    logger.info(f"Before processing events data {df.shape}")

    # Process XML data
    data = []
    for _, row in df.iterrows():  
        is_role = row['Object_Name'] == 'RoleExtended'
        row_data = {'ID_Main': row['ID_Main']}
        
        try:
            root = ET.fromstring(row['Object_XML'])
            read_xml_values(root, row_data, is_role, 0)
            data.append(row_data)
        except ET.ParseError:
            continue

    df_user = pd.DataFrame(data).fillna('0')
    logger.info(f"XML rows {df_user.shape}")

    df = df.merge(df_user, on='ID_Main').sort_values('ID_Main')

    logger.info(f"After evaluation XML df shape {df.shape}")
    # Deduplication
    non_delete_df = df[df['Command'] != "DELETE"]
    cols_to_consider = [col for col in non_delete_df.columns 
                       if col not in ['ID_Main','msrepl_tran_version','Insert_Date','Execute_Date']]
    
    non_delete_df = non_delete_df.sort_values('ID_Main').drop_duplicates(subset=cols_to_consider, keep='last')
    df = pd.concat([non_delete_df, df[df['Command'] == "DELETE"]]).sort_values('ID_Main')

    # Process events with proper user state tracking
    xml_cols = [col for col in df.columns if col.startswith('XMLr_')]
    user_states = previous_user_states.copy()
    event_history = []
    user_apps = {}

    logger.info(f"Final df shape {df.shape}")
    logger.info (f"Number of NA values for df {len (df[df.isna().any(axis=1)])}") #Number of rows with NA values, expected is zero

    for _, row in df.iterrows():
        if pd.isna(row['Userid']):
            continue
            
        current_attributes = {}
        for col in xml_cols:
            if pd.notna(row[col]):
                attr_name = col.replace('XMLr_', '')
                current_attributes[attr_name] = row[col]

        userid = str(row['Userid'])  # Ensure string type for JSON serialization

        object_type = row['ObjectType']
        command = row['Command']
        
        # Initialize user state if not exists
        if userid not in user_states:
            user_states[userid] = {
                'exists': True,
                'attributes': current_attributes.copy(),
                'last_action': row['ID_Main'],
                'last_command': command,
                'object_type': object_type
            }
            if command == "DELETE": #the first event we found is delete so it not New User
                event_history.append(create_event(row, f'Delete {object_type}'))
            else:
                if object_type == 'Role':
                    event_history.append(create_event(row, f'Create New {object_type}'))  #Different syntax "Create New"
                else:
                    event_history.append(create_event(row, f'New {object_type}'))
            continue
            
        # Handle DELETE commands
        if command == 'DELETE':
            if user_states[userid]['exists']:
                event_history.append(create_event(row, f'Delete {object_type}'))
                user_states[userid]['last_action'] = row['ID_Main']
                user_states[userid]['last_command'] = command

                #For Role is different logic , so we need to look for changes even if DELETE
                if object_type != 'Role':
                    user_states[userid]['exists'] = False 

            if object_type != 'Role': #Same as we still want to compare attribs
                continue
            
        # Handle CREATE after DELETE
        if not user_states[userid]['exists'] and row['ID_Main'] > user_states[userid]['last_action']:
            user_states[userid] = {
                'exists': True,
                'attributes': current_attributes.copy(),
                'last_action': row['ID_Main'],
                'last_command': command,
                'object_type': object_type
            }
            #Recreate
            if object_type == 'Role':
                event_history.append(create_event(row, f'Create New {object_type}')) 
            else:
                event_history.append(create_event(row, f'New {object_type}')) 
            continue
            
        # Handle updates to existing users
        if user_states[userid]['exists']:
            previous_attributes = user_states[userid]['attributes']
            changed_attributes = {}
            
            list_of_apps = ''
            list_of_prev_apps = ''
            for attr, value in current_attributes.items():
                prev_value = previous_attributes.get(attr, '')
                if attr.find('Permission_') != -1: #when permissions we want to display always
                    changed_attributes[attr] = (prev_value, value)
                elif attr.find('appName_') != -1: #when app we want to display always
                    if prev_value != '' and prev_value != '0':
                        list_of_prev_apps = list_of_prev_apps + prev_value + ','
                    if value != '' and value != '0':
                        list_of_apps = list_of_apps + value + ','
                    #changed_attributes[attr] = (prev_value, value)
                elif prev_value != value:
                    changed_attributes[attr] = (prev_value, value)

            if list_of_apps != '' and list_of_apps != list_of_prev_apps: 
                list_of_apps= list_of_apps[:-1] if list_of_apps.endswith(',') else list_of_apps
                list_of_prev_apps= list_of_prev_apps[:-1] if list_of_prev_apps.endswith(',') else list_of_prev_apps
                changed_attributes['appName'] = (list_of_prev_apps, list_of_apps)
            
            # For Role is different logic , so we need to look for changes even if DELETE
            update_delete = 'Update' 
            if command == "DELETE":
                user_states[userid]['exists'] = False
                update_delete = 'Delete '

            # Update state with new attributes
            user_states[userid]['attributes'].update(current_attributes)
            user_states[userid]['last_action'] = row['ID_Main']
            user_states[userid]['last_command'] = command
            
            # Create events for changed attributes
            for attr, (old_val, new_val) in changed_attributes.items():
                
                label_attr = attr
                label_display = True

                val_attr = label_attr
                val_IDX = ''
                found_child = False

                if "Permission_" in attr:
                    found_child = True
                    val_attr = attr[:10]
                    val_IDX = attr[11:]
                if "appName_" in attr:
                    found_child = True
                    val_attr = attr[:7]
                    val_IDX = attr[8:]

                write_record = True
                if found_child:
                    if prev_value == '0' and new_val == '0':
                        write_record = False
                        
                if len(vals_to_show) > 0:
                    if val_attr in vals_to_show:
                        if found_child:
                            label_attr = labels_to_show[vals_to_show.index(val_attr)] + val_IDX
                        else:
                            label_attr = labels_to_show[vals_to_show.index(val_attr)]   
                    else:
                        label_display = False

                val_prev_value = old_val
                if val_prev_value == '' or val_prev_value == '0':
                    val_prev_value = 'NoValue'
                val_new_value = new_val
                if val_new_value == '' or val_new_value == '0':
                    val_new_value = 'NoValue'

                if write_record == True:
                    event_history.append({
                        'ID_Main': row['ID_Main'],
                        'Insert_Date': row['Insert_Date'],
                        'User_Name': row['User_Name'],
                        'ObjectType': object_type,
                        'Userid': userid,
                        'Tipo': f'{update_delete} {object_type}',
                        'previous_attribute_value': f"{label_attr} Last {val_prev_value}",
                        'new_attribute_value': f"{label_attr} New {val_new_value}",
                        'display_attr': label_display,
                        'role_permid':val_IDX
                    })

    output_df = pd.DataFrame(event_history).sort_values('ID_Main', ascending=False)
    logger.info(f"output_df shape {output_df.shape}")
    output_df['Insert_Date'] = output_df['Insert_Date'].dt.strftime('%Y-%m-%d %H:%M:%S.%f').str[:23]
    
    new_last_processed_id = df['ID_Main'].max() if not df.empty else last_processed_id
    return output_df, new_last_processed_id, user_states

def create_event(row, event_type):
    """Helper to create consistent event entries"""
    return {
        'ID_Main': row['ID_Main'],
        'Insert_Date': row['Insert_Date'],
        'User_Name': row['User_Name'],
        'ObjectType': row['ObjectType'],
        'Userid': row['Userid'],
        'Tipo': event_type,
        'previous_attribute_value': '',
        'new_attribute_value': '',
        'display_attr': True
    }
def find_permission(df_permissions, idperm):
    try:
        perm_name = df_permissions.loc[df_permissions['Perm_Id'] == idperm, 'Perm_Name'].values[0]
        return perm_name
    except IndexError:
        perm_name = "Not found"
        return perm_name

def main():
    try:
        logger = setup_logger("./newlog_cmgr.log")
        config_filen = './newlog_cmgr.json'

        #----- Inicio

        if os.path.isfile(config_filen):
            with open(config_filen, 'r') as f:
                config = json.load(f)
                s_server = config['database']['server']
                s_user = config['database']['user']
                s_pwd = config['database']['password']
                s_db = config['database']['database']
                fprev_data = config['files']['file_prev_data']
                fauditdb_data = config['files']['file_auditdb']
                file_pref_logt = config['files']['file_new_logt']
                vals_to_show = config['vals_to_show']
                labels_to_show = config['labels_to_show']
        else:
            #logger.error ("Can't continue")
            raise ConfigFile ()    
        
        date_forlog = datetime.now()
        date_forlog_str = date_forlog.strftime("%d%m%Y.log")
        file_new_logt = file_pref_logt + date_forlog_str
        date_forlog = date_forlog - timedelta (days=1) #Look for previous log 
        date_forlog_str = date_forlog.strftime("%d%m%Y.log")
        file_prev_logt = file_pref_logt + date_forlog_str
        
        conn_db = connect_to_ctrlmgr(s_server,s_user,s_pwd,s_db,logger)

        if conn_db == None:
            raise DBError
        else:
            logger.info ("Connetion ok, continue..")

        logger.info ("getting information from database")
        qry_auditlog = f"""SELECT * FROM Audit_Log_Service WHERE Insert_Date >= CONVERT(DateTime, DATEDIFF(DAY, 0, GETDATE()))
                        ORDER BY Insert_Date DESC"""
        input_df = execute_query (conn_db,qry_auditlog)

        qry_permissions = f"""SELECT * FROM permissions"""
        df_permissions = execute_query (conn_db,qry_permissions)

        logger.info ("Closing database")
        conn_db.close()

        if input_df.empty or df_permissions.empty:
            logger.info ("Error on queries, empty ")
            raise DBError
        else:
            logger.info (f"Queries ok, continue... input_df = {input_df.shape} df_permissions = {df_permissions.shape}")

        #input_df = pd.read_csv('audit_log_DB.dat') #Testing purposes
        #df_permissions = pd.read_csv ('perms.txt')
        df_permissions['Perm_Id'] = df_permissions['Perm_Id'].astype(str)

        #****File too big for keeping record, we are not saving anymore
        #file_size = os.path.getsize(fauditdb_data) if os.path.exists(fauditdb_data) else 0
        #if file_size >= 3 * 1024 * 1024:
            # Create a backup file
            #backup_file = fauditdb_data + '.bak'
            #shutil.move (fauditdb_data, backup_file)


        #if os.path.isfile(fauditdb_data):
        #    input_df.to_csv (fauditdb_data,mode='a',header=False, index=False) #Save database information in file append
        #else:
        #    input_df.to_csv (fauditdb_data,index=False) #Save database information in file with headers first time
        #****File too big for keeping record, we are not saving anymore

        logger.info ("Reading file to process")
        # Load previous processing state
        state = load_processing_state()
        last_processed_id = state['last_processed_id']
        user_states = state.get('user_states', {})
        
        # Process new data
        result_df, new_last_id, new_user_states = process_csv(
            input_df, last_processed_id, user_states, vals_to_show, labels_to_show,logger
        )
        
        if result_df.empty:
            logger.info("No new rows to process.")
            #return # Still not return since we want to write the previous file and new file with new name
        else:
            # Save new state
            save_processing_state({
                'last_processed_id': new_last_id,
                'user_states': new_user_states
            })
        
        # Read previous content if exists
        previous_content = []
        logger.info(f"Looking previous file {file_prev_logt}")
        if os.path.exists(file_prev_logt):
            logger.info("Reading previous lines ")
            with open(file_prev_logt, 'r', encoding='utf-8') as f:
                previous_content = f.readlines()
            logger.info(f"Total previous lines {len(previous_content)} ")
        
        # Write new content first, then previous content
        with open(file_new_logt, 'w', encoding='utf-8') as f:
            # Write new events (sorted newest first)
            if not result_df.empty:
                for _, row in result_df.sort_values('ID_Main', ascending=False).iterrows():

                    #object_type = row['Tipo']
                    if row['display_attr'] == True:

                        userid = str(row['Userid'])
                        userid = str(userid).replace('.0', '')

                        if "password" in row['previous_attribute_value']: #When we find that password attrib changed we only want to display a generic message
                            line = (f"{row['Insert_Date']}|Usuario Ejecutor {row['User_Name']}|"
                                    f"{row['ObjectType']} Afectado {userid}|Tipo {row['ObjectType']}|"
                                    f"Change Password\n")
                        else:    
                            if row['previous_attribute_value'] != '':
                                
                                if row['ObjectType'] == "Role":
                                    perm_name = find_permission(df_permissions,row['role_permid'])
                                    if 'Delete' in row['Tipo']:
                                        perm_name = f"Delete {perm_name}"
                                    elif 'true' in row['new_attribute_value']:
                                        perm_name = f"Grant {perm_name}"
                                    else:
                                        perm_name = f"Deny {perm_name}"

                                    line = (f"{row['Insert_Date']}|Usuario Ejecutor {row['User_Name']}|"
                                        f"{row['ObjectType']} Afectado {userid}|Tipo {row['ObjectType']}|"
                                        f"{perm_name}\n")
                                else:
                                    line = (f"{row['Insert_Date']}|Usuario Ejecutor {row['User_Name']}|"
                                        f"{row['ObjectType']} Afectado {userid}|Tipo {row['ObjectType']}|"
                                        f"{row['Tipo']} {row['previous_attribute_value']}| "
                                        f"{row['Tipo']} {row['new_attribute_value']}\n")
                            else:
                                line = (f"{row['Insert_Date']}|Usuario Ejecutor {row['User_Name']}|"
                                    f"{row['ObjectType']} Afectado {userid}|Tipo {row['ObjectType']}|{row['Tipo']}\n")
                        f.write(line)
                
            # Append previous content
            f.writelines(previous_content)
        
        logger.info(f"Processed {len(result_df)} new events. Last ID: {new_last_id}")

    except ConfigFile as e:
        logger.error ("Can't continue without config file, create Config File or --Contact Support")

    except ShapeError as e:
        logger.error ("Shapes for CMS and previous data not compatible, --Contact Support")

    except DBError as e:
        logger.error ("Error when connecting to Database, --Contact Support")

    except NoChanges as e:
        logger.info ("Ending gracefully, no changes to report")

    except Exception as e:
        logger.error(f"{e} --Contact Support",exc_info=True)
        
    finally:
        logger.info (f"Iteraction ended")
        # Remove the file handler to close the log file
        handlers = logger.handlers[:] 
        for handler in handlers:
            logger.removeHandler(handler)
            handler.close() 


if __name__ == "__main__":
    main()